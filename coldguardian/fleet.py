"""Collect Linux host-watch observations over operator-configured SSH."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import json
import os
import selectors
import signal
import subprocess
import time

from . import hostwatch
from .endpoints import HOST_NAME
from .scan import finding


SCOPE = 'fleet'
STATUSES = ('ok', 'unreachable', 'error')
GAPS = {
    'fleet_unreachable': 'SSH did not connect or the probe timed out.',
    'fleet_error': 'The SSH host-watch probe did not return a valid result.',
    'fleet_listeners': 'Listener attribution is incomplete. Check access to ss and /proc.',
    'fleet_persistence': 'Persistence coverage is incomplete. Check access to the watched files.',
    'fleet_baseline': 'No approved persistence reference. Review this scan before approving its baseline.',
}
DEADLINE = 15
MAX_PARALLEL = 4
STDOUT_LIMIT = 1024 * 1024
STDERR_LIMIT = 16 * 1024
PROBE_COMMAND = 'PYTHONDONTWRITEBYTECODE=1 coldguardian host-watch-probe'
SSH_OPTIONS = (
    '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=yes',
    '-o', 'UpdateHostKeys=no', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
    '-o', 'ForwardX11=no', '-o', 'PermitLocalCommand=no', '-o', 'ControlPath=none',
    '-o', 'RemoteCommand=none', '-o', 'SessionType=default', '-o', 'ForkAfterAuthentication=no',
)


class OutputLimit(ValueError):
    pass


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    return left


def ssh_args(host):
    if not isinstance(host, str) or not HOST_NAME.fullmatch(host):
        raise ValueError('invalid SSH alias')
    return ['ssh', *SSH_OPTIONS, '--', host, PROBE_COMMAND]


def capture(host):
    deadline = time.monotonic() + DEADLINE
    with selectors.DefaultSelector() as pipes, subprocess.Popen(
        ssh_args(host), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    ) as proc:
        try:
            pipes.register(proc.stdout, selectors.EVENT_READ, STDOUT_LIMIT)
            pipes.register(proc.stderr, selectors.EVENT_READ, STDERR_LIMIT)
            stdout = bytearray()
            while pipes.get_map():
                for key, _ in pipes.select(remaining(deadline)):
                    remaining(deadline)
                    chunk = os.read(key.fd, min(65536, key.data + 1))
                    if len(chunk) > key.data:
                        raise OutputLimit()
                    if not chunk:
                        pipes.unregister(key.fileobj)
                    else:
                        pipes.modify(key.fileobj, selectors.EVENT_READ, key.data - len(chunk))
                        if key.fileobj is proc.stdout:
                            stdout.extend(chunk)
            code = proc.wait(timeout=remaining(deadline))
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            raise
        remaining(deadline)
        return code, stdout


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate probe field')
    return obj


def text_field(value):
    return isinstance(value, str) and bool(value) and '\x00' not in value


def valid_address(text):
    try:
        hostwatch.listener_address(text)
        return True
    except ValueError:
        return False


def valid_listener(row):
    return (
        isinstance(row, dict)
        and {'category', 'address', 'port', 'protocol'} <= row.keys()
        and row.keys() <= {'category', 'address', 'port', 'protocol', 'process', 'pid', 'binary'}
        and row['category'] == 'host_listener'
        and row['protocol'] in ('tcp', 'udp')
        and text_field(row['address']) and valid_address(row['address'])
        and type(row['port']) is int and 1 <= row['port'] <= 65535
        and ('process' not in row or text_field(row['process']))
        and ('pid' not in row or type(row['pid']) is int and row['pid'] > 0)
        and ('binary' not in row or text_field(row['binary']) and row['binary'].startswith('/'))
    )


def parse_probe(output):
    result = json.loads(output.decode('utf-8'), object_pairs_hook=unique_object)
    if not (
        isinstance(result, dict) and result.keys() == {'version', 'listeners', 'attributed', 'hashes', 'readable'}
        and type(result['version']) is int and result['version'] == 1
        and type(result['attributed']) is bool and type(result['readable']) is bool
        and isinstance(result['listeners'], list) and all(map(valid_listener, result['listeners']))
        and hostwatch.valid_hashes(result['hashes'])
    ):
        raise ValueError('invalid host-watch probe')
    for row in result['listeners']:
        row['address'] = hostwatch.listener_address(row['address'])[0]
    return result


def fetch(host):
    try:
        code, stdout = capture(host)
        if code == 0:
            return 'ok', parse_probe(stdout), None
        return ('unreachable' if code == 255 else 'error'), None, 'SSHExit'
    except (TimeoutError, subprocess.TimeoutExpired):
        return 'unreachable', None, 'TimeoutError'
    except (OSError, ValueError, RecursionError) as error:
        return 'error', None, type(error).__name__


def stored(entries, label, destination):
    entry = entries.get(label) if isinstance(entries, dict) else None
    return entry if isinstance(entry, dict) and entry.get('ssh') == destination else {}


def references(c, baseline, snapshot=None):
    approved = (baseline or {}).get('fleet_persistence')
    observed = (snapshot or {}).get('fleet_persistence')
    result = {}
    for label, destination in c.get('fleet_hosts', {}).items():
        hashes = stored(approved, label, destination).get('hashes')
        if not hostwatch.valid_hashes(hashes):
            hashes = None
        candidate = stored(observed, label, destination)
        if type(candidate.get('readable')) is bool and hostwatch.valid_hashes(candidate.get('hashes')):
            hashes = candidate['hashes'] if candidate['readable'] else (hashes or {}) | candidate['hashes']
        if hashes is not None:
            result[label] = {'ssh': destination, 'hashes': hashes}
    return result


def summaries(c, state):
    entries = state.get('fleet_host_watch') if isinstance(state, dict) else None
    rows = []
    for label, destination in sorted(c['fleet_hosts'].items()):
        saved = stored(entries, label, destination)
        status = saved.get('status')
        rows.append({'host': label, 'status': status if status in STATUSES else 'not_scanned',
                     'coverage_complete': status == 'ok' and saved.get('coverage_complete') is True})
    return rows


def collect(hosts, approved):
    rows, summaries, snapshots = [], {}, {}
    labels = sorted(hosts)
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as workers:
        results = workers.map(fetch, (hosts[label] for label in labels))
        for label, (status, probe, error) in zip(labels, results):
            target = {'scope': SCOPE, 'host': label}
            gaps = []
            if status != 'ok':
                gaps.append(finding('coverage', component='fleet_' + status, error_type=error, **target))
            else:
                rows.extend(dict(row, **target) for row in probe['listeners'])
                snapshots[label] = {'ssh': hosts[label], 'hashes': probe['hashes'], 'readable': probe['readable']}
                baseline = approved.get(label)
                for component, covered in (('fleet_listeners', probe['attributed']),
                                           ('fleet_persistence', probe['readable']),
                                           ('fleet_baseline', baseline is not None)):
                    if not covered:
                        gaps.append(finding('coverage', component=component, **target))
                if baseline is not None:
                    rows.extend(dict(row, **target) for row in hostwatch.persistence_drift(probe['hashes'], baseline['hashes']))
            rows.extend(gaps)
            rows.append(finding('source_summary', status=status, **target))
            summaries[label] = {'ssh': hosts[label], 'status': status, 'coverage_complete': not gaps}
    return rows, summaries, snapshots
