"""Passive discovery from local neighbor, peer and listener tables."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import sys

from . import hostwatch, notify, sinks
from .baseline import approved_snapshot
from .report import atomic_json, load_json
from .scan import ARP_TABLE, SCAN_ERRORS, command, valid_ip, valid_mac
from .scope import tailscale_address


VERSION = 1
STATE_FILE = 'watch-state.json'
FINDING_ID = re.compile(r'watch:(arp|tailscale|listeners):[0-9a-f]{64}')
BSD_NEIGHBOR = re.compile(r'\(([^)]+)\) at (\S+) on (\S+)')
NEIGHBOR_STATES = {'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT', 'NOARP'}


@dataclass(frozen=True)
class Snapshot:
    rows: list[dict]
    ipv4_only: bool = False


def neighbor(ip, mac, interface, state):
    ip = valid_ip(ip) if isinstance(ip, str) else None
    if isinstance(mac, str):
        mac = mac.lower()
    if ip and valid_mac(mac) and isinstance(interface, str) and interface:
        return {'ip': ip, 'mac': mac, 'interface': interface, 'state': state}
    return None


def parse_proc_arp(raw):
    for line in raw.splitlines()[1:]:
        fields = line.split()
        if len(fields) != 6 or fields[1] != '0x1':
            continue
        ip, _, flags, mac, _, interface = fields
        if re.fullmatch(r'0x[0-9a-fA-F]+', flags) and int(flags, 16) & 2:
            state = 'PERMANENT' if int(flags, 16) & 4 else 'COMPLETE'
            if row := neighbor(ip, mac, interface, state):
                yield row


def parse_ip_neighbors(raw):
    rows = json.loads(raw)
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError('Invalid neighbor table')
    for row in rows:
        states = row.get('state', [])
        if isinstance(states, str):
            states = [states]
        if not isinstance(states, list) or any(not isinstance(state, str) for state in states):
            raise ValueError('Invalid neighbor state')
        states = {state.upper() for state in states}
        if not states or not states <= NEIGHBOR_STATES:
            continue
        if item := neighbor(row.get('dst'), row.get('lladdr'), row.get('dev'), ','.join(sorted(states))):
            yield item


def parse_bsd_arp(raw):
    for line in raw.splitlines():
        if match := BSD_NEIGHBOR.search(line):
            ip, mac, interface = match.groups()
            if re.fullmatch(r'[0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5}', mac):
                mac = ':'.join(part.zfill(2) for part in mac.split(':'))
            if row := neighbor(ip, mac, interface, 'COMPLETE'):
                yield row


def collect_neighbors():
    if sys.platform.startswith('linux'):
        try:
            return Snapshot(list(parse_ip_neighbors(command(['ip', '-j', 'neigh', 'show'], 2))))
        except SCAN_ERRORS:
            try:
                return Snapshot(list(parse_proc_arp(ARP_TABLE.read_text())), ipv4_only=True)
            except (OSError, UnicodeError):
                return None
    try:
        return Snapshot(list(parse_bsd_arp(command(['arp', '-an'], 2).decode())), ipv4_only=True)
    except SCAN_ERRORS:
        return None


def parse_tailscale(raw):
    status = json.loads(raw)
    if not isinstance(status, dict) or status.get('BackendState') != 'Running' or 'Peer' not in status:
        return None
    peers = status['Peer']
    if peers is None:
        return []
    if not isinstance(peers, dict):
        raise ValueError('Invalid Tailscale peer table')
    rows = []
    for key, peer in peers.items():
        if not isinstance(peer, dict):
            raise ValueError('Invalid Tailscale peer')
        peer_id = peer.get('ID') or key
        hostname, online, addresses = peer.get('HostName', ''), peer.get('Online', False), peer.get('TailscaleIPs')
        if not all(isinstance(value, str) for value in (hostname, peer_id)) or type(online) is not bool:
            raise ValueError('Invalid Tailscale peer identity')
        if addresses is None:
            addresses = []
        if not isinstance(addresses, list):
            raise ValueError('Invalid Tailscale peer addresses')
        ips = sorted({str(tailscale_address(ip, 'Tailscale peer')) for ip in addresses})
        rows.append({'peer_id': peer_id, 'hostname': hostname, 'online': online, 'tailscale_ips': ips})
    return rows


def collect_tailscale():
    try:
        rows = parse_tailscale(command(['tailscale', 'status', '--json'], 2))
    except SCAN_ERRORS:
        return None
    return Snapshot(rows) if rows is not None else None


def collect_listeners():
    rows = hostwatch.listener_inventory()
    return Snapshot(rows) if rows is not None else None


COLLECTORS = {'arp': collect_neighbors, 'tailscale': collect_tailscale, 'listeners': collect_listeners}
KEY_FIELDS = {'arp': ('ip', 'interface'), 'tailscale': ('peer_id',), 'listeners': ('proto', 'bind_addr', 'port')}
KINDS = {
    'arp': ('added_neighbors', 'removed_neighbors'),
    'tailscale': ('added_tailscale_peers', 'removed_tailscale_peers'),
    'listeners': ('added_listeners', 'removed_listeners'),
}
ALERT_LABELS = {
    'added_neighbors': 'New neighbor',
    'changed_mac': 'Neighbor MAC changed',
    'added_tailscale_peers': 'New Tailscale peer',
    'added_listeners': 'New listening endpoint',
}


class WatchLockBusyError(ValueError):
    pass


@contextmanager
def state_lock(directory):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise ValueError('Watch state directory cannot be a symlink.')
    fd = os.open(directory / '.watch.lock', os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'rb') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WatchLockBusyError('Another watch pass is active in this state directory.') from None
        yield


def load_state(directory, settings):
    fingerprint = settings.get('_fingerprint')
    empty = {'schema_version': VERSION, 'fingerprint': fingerprint, 'sources': {}, 'sent': {}}
    state = load_json(directory / STATE_FILE, empty)
    if (not isinstance(state, dict) or state.get('schema_version') != VERSION
            or not isinstance(state.get('sources'), dict) or not isinstance(state.get('sent'), dict)):
        raise ValueError('Invalid watch state.')
    return state if state.get('fingerprint') == fingerprint else empty


def read_baseline(directory, settings):
    baseline = load_json(directory / 'baseline.json', {})
    if not isinstance(baseline, dict):
        raise ValueError('Invalid baseline.')
    if not settings:
        return baseline
    if baseline.get('fingerprint') != settings['_fingerprint']:
        return {}
    return approved_snapshot({'snapshot': dict(baseline, complete=True)}, settings)


def index_rows(source, rows, settings):
    indexed = {}
    scope = settings.get('_lan')
    for row in sorted(rows, key=lambda item: json.dumps(item, sort_keys=True)):
        if source == 'arp' and scope and ipaddress.ip_address(row['ip']) not in scope:
            continue
        key = json.dumps([row[field] for field in KEY_FIELDS[source]])
        if key not in indexed or (source == 'listeners' and indexed[key]['process'] is None):
            indexed[key] = row
    return indexed


def finding_id(source, key, row):
    identity = [key, row['mac']] if source == 'arp' else [key]
    digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    return f'watch:{source}:{digest}'


def approval_finding(item_id):
    return {'category': 'watch_change', 'fingerprint': item_id}


def require_active_finding(directory, settings, item_id):
    if not (match := FINDING_ID.fullmatch(item_id)):
        raise ValueError('Invalid watch finding ID.')
    state = load_state(directory, settings)
    if item_id not in state['sources'].get(match[1], {}).get('active', {}):
        raise ValueError('Approve an active finding from the watch state.')


def neighbor_change(row, old, prior, baseline):
    ip, mac = row['ip'], row['mac']
    known_mac = baseline.get('macs', {}).get(ip)
    previous_mac = known_mac or prior.get('previous_mac') or old.get('mac')
    if previous_mac and previous_mac != mac:
        return 'changed_mac', {'previous_mac': previous_mac}
    if ip in baseline.get('hosts', {}) or mac == known_mac:
        return None, {}
    return 'added_neighbors', {}


def new_change(source, row, old, prior, settings, baseline):
    if source == 'arp':
        return neighbor_change(row, old, prior, baseline)
    if source == 'tailscale':
        approved_ips = settings.get('tailscale_peers', ())
        known = any(ip in approved_ips for ip in row['tailscale_ips'])
    else:
        bind, exposure = hostwatch.listener_address(row['bind_addr'])
        local = settings.get('hosts', {}).get(settings.get('local_host'))
        local_bind = f'[{local}]' if local and ':' in local else local
        known = exposure == 'loopback' or (
            row['proto'] == 'tcp' and bind == local_bind and row['port'] in baseline.get('hosts', {}).get(local, ())
        )
    return (None if known else KINDS[source][0]), {}


def compare(source, current, previous, settings, baseline, approvals, diff, *, ipv4_only):
    old_items, old_active = previous.get('items', {}), previous.get('active', {})
    active = {}
    for key, row in sorted(current.items()):
        item_id = finding_id(source, key, row)
        if item_id in approvals:
            continue
        prior = old_active.get(item_id, {})
        kind, extra = new_change(source, row, old_items.get(key, {}), prior, settings, baseline)
        if kind:
            item = dict(row, **extra, finding_id=item_id)
            active[item_id] = dict(item, kind=kind)
            if not prior or prior['kind'] != kind:
                diff[kind].append(item)
    missing = old_items.keys() - current.keys()
    unobserved = {key for key in missing if ipv4_only and ':' in old_items[key]['ip']}
    diff[KINDS[source][1]].extend(old_items[key] for key in sorted(missing - unobserved))
    kept = {key: old_items[key] for key in unobserved}
    kept_ids = {finding_id(source, key, row) for key, row in kept.items()}
    saved = {key: old_active[key] for key in (kept_ids & old_active.keys()) - approvals}
    return {'items': current | kept, 'active': active | saved}, active


def deliver(path, state, active, settings, stopping):
    destinations = {sinks.sink_id(sink): sink for sink in settings.get('alerts', ())}
    target = settings.get('ntfy', notify.LEGACY_TARGET)
    if target is not None and (target is not notify.LEGACY_TARGET or notify.TOPIC_ENV in os.environ):
        key = 'ntfy:' + hashlib.sha256(
            json.dumps(target, sort_keys=True).encode() if target is not notify.LEGACY_TARGET
            else os.environ[notify.TOPIC_ENV].encode()
        ).hexdigest()
        destinations[key] = None
    outcomes = []
    for key, sink in destinations.items():
        if stopping():
            break
        sent = set(state['sent'].get(key, ()))
        fresh = active.keys() - sent
        if not fresh:
            continue
        counts = sorted(Counter(active[item]['kind'] for item in fresh).items())
        if sink is None:
            outcome = notify.send([f'{ALERT_LABELS[kind]} (x{count})' for kind, count in counts], target=target)
        else:
            alerts = [{'events': [kind], 'count': count} for kind, count in counts]
            body = sinks.payload(sink['kind'], 'alert', alerts, footer='Review the local watch-state.json file.')
            outcome = sinks.post(sink, body)
        outcomes.append(outcome['status'])
        if outcome['status'] == 'accepted':
            state['sent'][key] = sorted(sent | fresh)
            atomic_json(path, state)
    return ('failed' if 'failed' in outcomes else 'accepted' if 'accepted' in outcomes else
            'quiet' if destinations else 'disabled')


def tick(directory, baseline_dir, settings, sources, *, send_notifications, stopping):
    path = directory / STATE_FILE
    baseline = read_baseline(baseline_dir, settings)
    approvals = {
        entry['finding'].get('fingerprint') for entry in baseline.get('approvals', ())
        if entry['finding'].get('category') == 'watch_change'
    }
    state = load_state(directory, settings)
    diff = {kind: [] for kinds in KINDS.values() for kind in kinds}
    diff['changed_mac'] = []
    counts, eligible = dict.fromkeys(sources), {}
    for source in sources:
        if stopping():
            break
        snapshot = COLLECTORS[source]()
        if snapshot is None:
            continue
        current = index_rows(source, snapshot.rows, settings)
        counts[source] = len(current)
        previous = state['sources'].get(source, {})
        update, observed = compare(source, current, previous, settings, baseline, approvals, diff,
                                   ipv4_only=snapshot.ipv4_only)
        state['sources'][source] = update
        eligible.update(observed)
    active = {key for snapshot in state['sources'].values() for key in snapshot['active']} - approvals
    state['sent'] = {key: sorted(set(sent) & active) for key, sent in state['sent'].items()}
    atomic_json(path, state)
    return {
        'schema_version': VERSION, 'timestamp': datetime.now(timezone.utc).isoformat(),
        'collected': counts, 'diff': diff,
        'notification': deliver(path, state, eligible, settings, stopping) if send_notifications else 'disabled',
    }
