"""Read-only scan report history and deterministic report diffing."""
from collections import defaultdict
import datetime
import errno
import json
import os
from pathlib import Path
import re
import stat

from . import notify
from .report import (
    ARCHIVE_STAMP, COVERAGE_MESSAGES, DNS_TELEMETRY, REPORT_OBSERVATIONS, JournalCorruption,
    archive_time, incomplete_record, safe_finding,
)
from .scan import config, valid_ip


DEFAULT_LIMIT = 20
MAX_CONFIG_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_JOURNAL_LINE_BYTES = 16 * 1024 * 1024
STAMP_RE = re.compile(r'^[0-9]{8}T[0-9]{6}\.[0-9]{6}Z$')
ISO_STAMP_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$')
SAFE_TEXT_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,300}$')
SAFE_MODE_RE = re.compile(r'^[a-zA-Z0-9_-]{1,32}$')
SHORTHANDS = frozenset({'latest', 'previous'})

NON_FINDING_CATEGORIES = REPORT_OBSERVATIONS | DNS_TELEMETRY | {'baseline_approved', 'baseline_enrolled'}
COVERAGE_CATEGORIES = frozenset({'coverage', 'baseline_missing', 'baseline_mismatch'})
HIGH_CATEGORIES = frozenset({
    'risky_service', 'kev_match', 'upnp_mapping', 'tailscale_funnel',
    'persistence_drift', 'dns_feed_match', 'link_feed_hit', 'login_burst',
})

SEVERITY_RANKS = {
    'info': 1,
    'low': 2,
    'warning': 3,
    'medium': 3,
    'high': 4,
    'critical': 5,
    'expired': 6,
}

IDENTITY_FIELDS = (
    'category', 'rule', 'component', 'scope', 'host', 'ip', 'client_ip',
    'network', 'node', 'endpoint', 'kind', 'protocol', 'port',
    'internal_port', 'remote_ip', 'service', 'product', 'path',
    'server_name', 'cve',
)

COMPARED_FIELDS = (
    'level', 'severity', 'delivery_class', 'triage_label', 'triage_reason',
    'match', 'ports', 'count', 'window_seconds', 'days_left', 'not_after',
    'change', 'sha256', 'version', 'auth_methods', 'error_type', 'optional',
    'summary',
)


def validate_report_ref(value):
    if not isinstance(value, str) or not value or '\x00' in value or '/' in value or '\\' in value or '..' in value:
        raise ValueError('Invalid report ID.')
    if value in SHORTHANDS:
        return value
    if not STAMP_RE.fullmatch(value):
        raise ValueError('Invalid report ID.')
    archive_time(value)
    return value


def validate_limit(limit, *, maximum=None):
    if type(limit) is not int or limit <= 0:
        raise ValueError('Limit must be a positive integer.')
    if maximum is not None and limit > maximum:
        raise ValueError(f'Limit must be between 1 and {maximum}.')
    return limit


def _is_symlink_entry(dir_fd, name):
    try:
        return stat.S_ISLNK(os.lstat(name, dir_fd=dir_fd).st_mode)
    except OSError:
        return False


def _open_dir_nofollow(raw_path, *, allow_missing=False, allow_relative=False, label='Directory'):
    if not isinstance(raw_path, (str, Path)):
        raise ValueError(f'Invalid {label.lower()}.')
    text = str(raw_path)
    if not text or '\x00' in text:
        raise ValueError(f'Invalid {label.lower()}.')
    absolute = text.startswith('/')
    if not absolute and not allow_relative:
        raise ValueError(f'{label} must be an absolute path.')
    parts = text.split('/')
    segments = []
    for part in parts:
        if part == '':
            continue
        if part in ('.', '..'):
            raise ValueError(f'{label} must not contain relative path segments.')
        segments.append(part)
    try:
        fd = os.open('/' if absolute else '.', os.O_RDONLY | os.O_DIRECTORY)
    except OSError as error:
        raise ValueError(f'{label} cannot be opened safely.') from error
    try:
        for segment in segments:
            try:
                next_fd = os.open(segment, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError as error:
                if allow_missing:
                    os.close(fd)
                    return None
                raise ValueError(f'{label} not found.') from error
            except OSError as error:
                if error.errno == errno.ELOOP or (error.errno == errno.ENOTDIR and _is_symlink_entry(fd, segment)):
                    raise ValueError(f'{label} or an ancestor directory cannot be a symlink.') from error
                raise ValueError(f'{label} cannot be opened safely.') from error
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_config_file(path):
    if not isinstance(path, (str, Path)):
        raise ValueError('Missing configuration.')
    raw_path = str(path)
    if not raw_path or '\x00' in raw_path or raw_path.endswith('/'):
        raise ValueError('Invalid configuration path.')
    parent_str, sep, filename = raw_path.rpartition('/')
    if not filename or filename in ('.', '..'):
        raise ValueError('Invalid configuration path.')
    if sep:
        parent_target = '/' if parent_str == '' else parent_str
        dir_fd = _open_dir_nofollow(parent_target, allow_missing=False, allow_relative=not raw_path.startswith('/'),
                                    label='Configuration directory')
    else:
        dir_fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except FileNotFoundError as error:
            raise ValueError('Configuration file not found.') from error
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise ValueError('Configuration file cannot be a symlink.') from error
            raise ValueError('Could not read configuration file.') from error
    finally:
        os.close(dir_fd)
    with os.fdopen(fd, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError('Configuration must be a regular file.')
        data = handle.read(MAX_CONFIG_BYTES + 1)
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError('Configuration file exceeds maximum supported size.')
    try:
        settings = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError('Could not parse configuration JSON.') from error
    if not isinstance(settings, dict):
        raise ValueError('Configuration must be a JSON object.')
    return config(settings)


def _open_output_dir(outdir):
    return _open_dir_nofollow(outdir, allow_missing=True, allow_relative=False, label='Output directory')


def _read_regular_file(dir_fd, name, *, max_bytes=MAX_REPORT_BYTES):
    if not isinstance(name, str) or not name or '/' in name or '\\' in name or '\x00' in name or name in ('.', '..'):
        raise ValueError('Invalid archived report filename.')
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError('Refused symlinked report file.') from error
        raise ValueError('Could not open archived report file.') from error
    with os.fdopen(fd, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError('Archived report must be a regular file.')
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError('Archived report exceeds maximum supported size.')
    return data


def _validate_findings_list(findings):
    if not isinstance(findings, list) or not all(
        isinstance(item, dict) and isinstance(item.get('category'), str) and item['category']
        for item in findings
    ):
        raise ValueError('Report findings must be a list of finding objects.')


def _parse_optional_timestamp(value, report_id):
    if value is None:
        return archive_time(report_id)
    if not isinstance(value, str):
        raise ValueError('Invalid report timestamp.')
    if STAMP_RE.fullmatch(value):
        return archive_time(value)
    if ISO_STAMP_RE.fullmatch(value):
        fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
        return datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    raise ValueError('Invalid report timestamp.')


def _iter_journal_reports(dir_fd):
    try:
        fd = os.open('alerts.jsonl', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError('Refused symlinked report file.') from error
        raise ValueError('Could not open archived report file.') from error
    with os.fdopen(fd, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError('Archived report must be a regular file.')
        number = 0
        while True:
            line = handle.readline(MAX_JOURNAL_LINE_BYTES + 1)
            if not line:
                break
            number += 1
            if len(line) > MAX_JOURNAL_LINE_BYTES:
                raise JournalCorruption(f'Corrupt alert journal at line {number}: record exceeds maximum size.')
            try:
                row = json.loads(line.decode('utf-8'))
                if not isinstance(row, dict):
                    raise ValueError('Report record must be a JSON object.')
                created = archive_time(row['timestamp'])
                if 'expired_through' in row:
                    archive_time(row['expired_through'])
                _validate_findings_list(row['findings'])
            except (UnicodeDecodeError, ValueError, KeyError, TypeError, RecursionError) as error:
                if isinstance(error, json.JSONDecodeError) and not line.endswith(b'\n') and incomplete_record(error):
                    break
                raise JournalCorruption(f'Corrupt alert journal at line {number}.') from error
            if row['findings'] and row['findings'][0]['category'] == 'scan_summary':
                yield {'report_id': row['timestamp'], 'created': created, 'record': row}


def _iter_reports(outdir):
    dir_fd = _open_output_dir(Path(outdir))
    if dir_fd is None:
        return
    journal_ids = set()
    try:
        for entry in _iter_journal_reports(dir_fd):
            journal_ids.add(entry['report_id'])
            yield entry
        for name in sorted(os.listdir(dir_fd)):
            if not name.endswith('.json'):
                continue
            stem = name[:-5]
            if not STAMP_RE.fullmatch(stem):
                continue
            try:
                stem_time = archive_time(stem)
            except ValueError:
                continue
            raw = _read_regular_file(dir_fd, name)
            if raw is None:
                continue
            try:
                payload = json.loads(raw.decode('utf-8'))
            except (UnicodeDecodeError, ValueError, RecursionError) as error:
                raise ValueError(f'Corrupt archived report {name}.') from error
            if not isinstance(payload, dict):
                raise ValueError(f'Archived report {name} must be a JSON object.')
            try:
                _validate_findings_list(payload.get('findings'))
                created = _parse_optional_timestamp(payload.get('timestamp'), stem) if 'timestamp' in payload else stem_time
            except ValueError as error:
                raise ValueError(f'Corrupt archived report {name}: {error}') from error
            if stem not in journal_ids:
                yield {'report_id': stem, 'created': created, 'record': payload}
    finally:
        os.close(dir_fd)


def load_reports(outdir):
    by_id = {}
    for entry in _iter_reports(outdir):
        by_id[entry['report_id']] = entry
    return sorted(by_id.values(), key=lambda entry: (entry['created'], entry['report_id']), reverse=True)


def _extract_mode(record):
    for key in ('mode', 'profile'):
        value = record.get(key)
        if isinstance(value, str) and SAFE_MODE_RE.fullmatch(value):
            return value
    return None


def _is_incomplete(record):
    if record.get('incomplete') is True or record.get('status') == 'incomplete':
        return True
    for item in record['findings']:
        category = item.get('category')
        if category in ('baseline_missing', 'baseline_mismatch'):
            return True
        if (category == 'coverage'
                and item.get('component') not in ('notification_delivery', 'alert_sink_delivery')
                and not item.get('optional')):
            return True
        if category == 'scan_summary' and (
            item.get('network_complete') is False or item.get('log_coverage_complete') is False
        ):
            return True
    return False


def _is_positive(record):
    return any(
        item.get('category') not in NON_FINDING_CATEGORIES | COVERAGE_CATEGORIES
        for item in record['findings']
    )


def _extract_hosts(record):
    hosts = set()
    raw_hosts = record.get('hosts')
    if isinstance(raw_hosts, dict):
        for host in raw_hosts:
            if isinstance(host, str) and host and SAFE_TEXT_RE.fullmatch(host):
                hosts.add(valid_ip(host) or host)
    elif isinstance(raw_hosts, list):
        for item in raw_hosts:
            if isinstance(item, str) and item and SAFE_TEXT_RE.fullmatch(item):
                hosts.add(valid_ip(item) or item)
            elif isinstance(item, dict):
                candidate = item.get('ip') or item.get('host')
                if isinstance(candidate, str) and candidate and SAFE_TEXT_RE.fullmatch(candidate):
                    hosts.add(valid_ip(candidate) or candidate)
    for item in record['findings']:
        category = item.get('category')
        if category in ('observed_host', 'service', 'new_device', 'new_ports',
                        'baseline_drift', 'risky_service', 'kev_match', 'tls_expiry'):
            ip = valid_ip(item.get('ip'))
            if ip:
                hosts.add(ip)
        elif category == 'peer_change' and item.get('change') != 'removed':
            ip = valid_ip(item.get('ip'))
            if ip:
                hosts.add(ip)
    return hosts


def _service_sort_key(service):
    return (
        service.get('host', ''),
        service.get('port', 0),
        service.get('protocol', ''),
        service.get('service', ''),
        service.get('product', ''),
        service.get('version', ''),
        service.get('address', ''),
        service.get('scope', ''),
    )


def _service_endpoint_key(entry, *, listener=False):
    if listener:
        return ('listener', entry.get('scope', ''), entry.get('host', ''),
                entry.get('address', ''), entry.get('protocol', 'tcp'), entry.get('port', 0))
    return ('network', entry.get('host', ''), entry.get('protocol', 'tcp'), entry.get('port', 0))


def _normalize_service_dict(raw):
    host = raw.get('host') or raw.get('ip') or raw.get('address')
    port = raw.get('port')
    if not isinstance(host, str) or not SAFE_TEXT_RE.fullmatch(host) or type(port) is not int or not 1 <= port <= 65535:
        return None
    protocol = raw.get('protocol', 'tcp')
    if not isinstance(protocol, str) or protocol.lower() not in ('tcp', 'udp'):
        protocol = 'tcp'
    entry = {'host': valid_ip(host) or host, 'port': port, 'protocol': protocol.lower()}
    for key in ('service', 'product', 'version', 'address', 'scope'):
        value = raw.get(key)
        if isinstance(value, str) and value and SAFE_TEXT_RE.fullmatch(value):
            entry[key] = value
    return entry


def _extract_services(record):
    services = {}
    for raw in record['findings']:
        category = raw.get('category')
        if category == 'service':
            safe = safe_finding(raw)
            if 'ip' in safe and 'port' in safe:
                entry = {'host': safe['ip'], 'port': safe['port'], 'protocol': 'tcp'}
                for key in ('service', 'product', 'version'):
                    if key in safe:
                        entry[key] = safe[key]
                services[_service_endpoint_key(entry)] = entry
        elif category == 'host_listener':
            safe = safe_finding(raw)
            host = safe.get('host') or safe.get('address')
            if host and 'port' in safe:
                entry = {'host': host, 'port': safe['port'], 'protocol': safe.get('protocol', 'tcp')}
                if 'process' in safe:
                    entry['service'] = safe['process']
                if 'address' in safe:
                    entry['address'] = safe['address']
                if 'scope' in safe:
                    entry['scope'] = safe['scope']
                services[_service_endpoint_key(entry, listener=True)] = entry
    raw_services = record.get('services')
    if isinstance(raw_services, list):
        for raw in raw_services:
            if isinstance(raw, dict):
                entry = _normalize_service_dict(raw)
                if entry is not None:
                    key = _service_endpoint_key(entry, listener=('scope' in entry or 'address' in entry))
                    services.setdefault(key, entry)
    raw_hosts = record.get('hosts')
    if isinstance(raw_hosts, dict):
        for host, ports in raw_hosts.items():
            if not isinstance(host, str) or not host or not SAFE_TEXT_RE.fullmatch(host) or not isinstance(ports, list):
                continue
            norm_host = valid_ip(host) or host
            for port in ports:
                if type(port) is int and 1 <= port <= 65535:
                    entry = {'host': norm_host, 'port': port, 'protocol': 'tcp'}
                    services.setdefault(_service_endpoint_key(entry), entry)
    elif isinstance(raw_hosts, list):
        for item in raw_hosts:
            if not isinstance(item, dict) or not isinstance(item.get('ports'), list):
                continue
            host = item.get('ip') or item.get('host')
            if not isinstance(host, str) or not host or not SAFE_TEXT_RE.fullmatch(host):
                continue
            norm_host = valid_ip(host) or host
            for port in item['ports']:
                if type(port) is int and 1 <= port <= 65535:
                    entry = {'host': norm_host, 'port': port, 'protocol': 'tcp'}
                    services.setdefault(_service_endpoint_key(entry), entry)
    for raw in record['findings']:
        if raw.get('category') == 'observed_host':
            safe = safe_finding(raw)
            if 'ip' in safe and isinstance(safe.get('ports'), list):
                for port in safe['ports']:
                    entry = {'host': safe['ip'], 'port': port, 'protocol': 'tcp'}
                    services.setdefault(_service_endpoint_key(entry), entry)
    return services


def _finding_level(raw, safe):
    for key in ('severity', 'level'):
        value = raw.get(key)
        if isinstance(value, str) and value.lower() in SEVERITY_RANKS:
            return value.lower()
    category = safe['category']
    if category == 'coverage':
        return 'info' if safe.get('optional') else 'warning'
    if category in ('baseline_missing', 'baseline_mismatch'):
        return 'warning'
    if raw.get('delivery_class') == 'hard_page' or raw.get('triage_label') == 'real_threat':
        return 'high'
    if category == 'kev_match':
        return 'high' if safe.get('match') != 'product' else 'medium'
    if category in HIGH_CATEGORIES:
        return 'high'
    if raw.get('delivery_class') == 'digest' or raw.get('triage_label') == 'likely_household':
        return 'low'
    return 'medium'


def _finding_summary(raw, safe):
    explicit = raw.get('summary')
    if isinstance(explicit, str) and SAFE_TEXT_RE.fullmatch(explicit):
        return explicit
    category = safe['category']
    if category == 'coverage':
        return COVERAGE_MESSAGES.get(safe.get('component'), 'A monitoring check is incomplete.')
    items = notify.notification_items([raw])
    if items:
        return next(iter(items.values()))['text']
    if category == 'baseline_missing':
        return 'No approved network reference exists.'
    if category in ('baseline_mismatch', 'baseline_scope_review'):
        return 'The network reference needs scope review.'
    check = safe.get('rule', safe.get('component', category))
    where = safe.get('ip') or safe.get('host') or safe.get('path') or ''
    return f'{check} ({where})' if where else check


def _normalize_finding(raw):
    safe = safe_finding(raw)
    item = dict(safe)
    item['check'] = safe.get('rule', safe.get('component', safe['category']))
    for key in ('delivery_class', 'triage_label', 'triage_reason'):
        if key in raw and isinstance(raw[key], str) and SAFE_TEXT_RE.fullmatch(raw[key]):
            if key == 'delivery_class' and raw[key] not in ('hard_page', 'digest'):
                continue
            if key == 'triage_label' and raw[key] not in ('real_threat', 'review_later', 'likely_household'):
                continue
            item[key] = raw[key]
    if 'endpoint' in raw and isinstance(raw['endpoint'], str) and SAFE_TEXT_RE.fullmatch(raw['endpoint']):
        item['endpoint'] = raw['endpoint']
    if 'ports' in item:
        item['ports'] = sorted(set(item['ports']))
    level = _finding_level(raw, safe)
    item['level'] = level
    if 'severity' in safe:
        item['severity'] = safe['severity']
    elif isinstance(raw.get('severity'), str) and raw['severity'].lower() in SEVERITY_RANKS:
        item['severity'] = raw['severity'].lower()
    item['summary'] = _finding_summary(raw, safe)
    return item


def _finding_identity(item):
    return {key: item[key] for key in IDENTITY_FIELDS if key in item}


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def _is_actionable(item):
    return item['category'] not in NON_FINDING_CATEGORIES | COVERAGE_CATEGORIES


def _is_escalated(before, after):
    if not _is_actionable(after):
        return False
    if SEVERITY_RANKS.get(after['level'], 0) > SEVERITY_RANKS.get(before['level'], 0):
        return True
    if after.get('delivery_class') == 'hard_page' and before.get('delivery_class') != 'hard_page':
        return True
    if after.get('match') == 'version' and before.get('match') == 'product':
        return True
    if set(after.get('ports', ())) - set(before.get('ports', ())):
        return True
    if (type(before.get('count')) is int and type(after.get('count')) is int
            and after['count'] > before['count']):
        return True
    if before.get('sha256') and after.get('sha256') and after['sha256'] != before['sha256']:
        return True
    return False


def _diff_findings(from_record, to_record):
    def grouped(record):
        buckets = defaultdict(list)
        for raw in record['findings']:
            if raw.get('category') in NON_FINDING_CATEGORIES:
                continue
            norm = _normalize_finding(raw)
            ident = _finding_identity(norm)
            buckets[_canonical_json(ident)].append((ident, norm))
        return buckets

    before_map = grouped(from_record)
    after_map = grouped(to_record)
    added, removed, changed = [], [], []
    for key in sorted(before_map.keys() | after_map.keys()):
        before_list = before_map.get(key, [])
        after_list = after_map.get(key, [])
        # Cancel out exact unchanged findings first (multiset match) so removing a duplicate
        # never shifts remaining entries and triggers a false change or escalation.
        after_by_sig = defaultdict(list)
        for pair in after_list:
            after_by_sig[_canonical_json(pair[1])].append(pair)
        rem_before = []
        for pair in before_list:
            sig = _canonical_json(pair[1])
            if after_by_sig[sig]:
                after_by_sig[sig].pop()
            else:
                rem_before.append(pair)
        rem_after = [pair for bucket in after_by_sig.values() for pair in bucket]
        rem_before.sort(key=lambda pair: _canonical_json(pair[1]))
        rem_after.sort(key=lambda pair: _canonical_json(pair[1]))

        paired = min(len(rem_before), len(rem_after))
        for idx in range(paired):
            ident, before = rem_before[idx]
            _, after = rem_after[idx]
            transitions = {}
            for field in COMPARED_FIELDS:
                if before.get(field) != after.get(field):
                    transitions[field] = {'from': before.get(field), 'to': after.get(field)}
            if transitions:
                changed.append({
                    'identity': ident,
                    'before': before,
                    'after': after,
                    'changes': transitions,
                    'escalated': _is_escalated(before, after),
                })
        for _, item in rem_after[paired:]:
            added.append(item)
        for _, item in rem_before[paired:]:
            removed.append(item)

    added.sort(key=lambda item: (item['category'], _canonical_json(_finding_identity(item)), item['summary']))
    removed.sort(key=lambda item: (item['category'], _canonical_json(_finding_identity(item)), item['summary']))
    changed.sort(key=lambda item: (item['identity']['category'], _canonical_json(item['identity'])))
    return added, removed, changed


def report_metadata(entry, *, is_latest):
    record = entry['record']
    incomplete = _is_incomplete(record)
    positive = _is_positive(record)
    status = 'bad' if positive else ('incomplete' if incomplete else 'clean')
    hosts = _extract_hosts(record)
    summary = next((f for f in record['findings'] if f.get('category') == 'scan_summary'), None)
    summary_hosts = summary.get('host_count') if isinstance(summary, dict) and type(summary.get('host_count')) is int else 0
    hosts_count = len(hosts) if ('hosts' in record or len(hosts) >= summary_hosts) else summary_hosts
    findings_count = sum(1 for f in record['findings'] if f.get('category') not in NON_FINDING_CATEGORIES)
    services = _extract_services(record)
    return {
        'report_id': entry['report_id'],
        'timestamp': entry['created'].strftime('%Y-%m-%dT%H:%M:%S.%fZ'),
        'mode': _extract_mode(record),
        'status': status,
        'incomplete': incomplete,
        'coverage': 'incomplete' if incomplete else 'complete',
        'findings_count': findings_count,
        'hosts_count': hosts_count,
        'services_count': len(services),
        'is_latest': is_latest,
    }


def list_reports(c, *, limit=DEFAULT_LIMIT, max_limit=None):
    limit = validate_limit(limit, maximum=max_limit)
    meta_by_id = {}
    for entry in _iter_reports(c['output_dir']):
        meta_by_id[entry['report_id']] = (
            entry['created'],
            entry['report_id'],
            report_metadata(entry, is_latest=False),
        )
    ordered = sorted(meta_by_id.values(), key=lambda row: (row[0], row[1]), reverse=True)
    latest_id = ordered[0][1] if ordered else None
    shown = []
    for index, (_, _, meta) in enumerate(ordered[:limit]):
        shown.append(dict(meta, is_latest=(index == 0)))
    return {
        'schema_version': 1,
        'command': 'history',
        'status': 'ok',
        'exit_code': 0,
        'limit': limit,
        'total': len(ordered),
        'truncated': len(ordered) > limit,
        'latest_report_id': latest_id,
        'reports': shown,
    }


def _select_reports_for_diff(outdir, from_ref, to_ref):
    explicit_ids = {ref for ref in (from_ref, to_ref) if ref not in SHORTHANDS}
    order = {}
    top_entries = {}
    wanted = {}
    for entry in _iter_reports(outdir):
        rid = entry['report_id']
        order[rid] = entry['created']
        if rid in explicit_ids:
            wanted[rid] = entry
        top_entries[rid] = entry
        if len(top_entries) > 2:
            oldest = min(top_entries.values(), key=lambda item: (item['created'], item['report_id']))
            del top_entries[oldest['report_id']]
    ordered_ids = sorted(order, key=lambda rid: (order[rid], rid), reverse=True)
    latest_id = ordered_ids[0] if ordered_ids else None
    previous_id = ordered_ids[1] if len(ordered_ids) >= 2 else None

    def resolve(ref):
        if ref == 'latest':
            if latest_id is None:
                raise ValueError('No archived scan reports found.')
            return top_entries[latest_id], True
        if ref == 'previous':
            if previous_id is None:
                raise ValueError('At least two archived scan reports are required.')
            return top_entries[previous_id], False
        if ref not in wanted:
            raise ValueError(f'Report ID not found: {ref}')
        return wanted[ref], (ref == latest_id)

    return ordered_ids, resolve


def _has_host_port_inventory(record):
    raw_hosts = record.get('hosts')
    if isinstance(raw_hosts, dict):
        return True
    if isinstance(raw_hosts, list) and any(
        isinstance(item, dict) and isinstance(item.get('ports'), list) for item in raw_hosts
    ):
        return True
    return False


def _coverage_warning(from_meta, to_meta, from_record, to_record):
    warnings = []
    from_inc, to_inc = from_meta['incomplete'], to_meta['incomplete']
    if from_inc and to_inc:
        warnings.append(
            'Both FROM and TO scans were incomplete; missing hosts, services, '
            'or findings may reflect scan gaps rather than resolved issues.'
        )
    elif to_inc:
        warnings.append(
            'The TO scan was incomplete; removed hosts, services, '
            'or findings may reflect scan gaps rather than resolved issues.'
        )
    elif from_inc:
        warnings.append(
            'The FROM scan was incomplete; newly listed hosts, services, '
            'or findings may have existed earlier without being observed.'
        )

    from_mode, to_mode = from_meta['mode'], to_meta['mode']
    if from_mode is None or to_mode is None:
        if from_mode is None and to_mode is None:
            warnings.append(
                'Scan mode is unknown for both FROM and TO (legacy reports); '
                'probe coverage may not be directly comparable.'
            )
        elif from_mode is None:
            warnings.append(
                f'The FROM report is a legacy archive without a recorded scan mode (compared against {to_mode}); '
                'probe coverage may not be directly comparable.'
            )
        else:
            warnings.append(
                f'The TO report is a legacy archive without a recorded scan mode (compared against {from_mode}); '
                'missing hosts, services, or findings may reflect coverage differences rather than resolved issues.'
            )
    elif from_mode != to_mode:
        if from_mode == 'deep' and to_mode == 'quick':
            warnings.append(
                'Scan modes differ (deep -> quick); quick scans skip full scope discovery and '
                'deep-only checks (service detection, risky services, offline advisories), so '
                'missing hosts, services, or findings may not be resolved.'
            )
        elif from_mode == 'quick' and to_mode == 'deep':
            warnings.append(
                'Scan modes differ (quick -> deep); quick scans cover a narrower scope and skip '
                'deep-only checks, so newly reported hosts, services, or findings may have existed earlier.'
            )
        else:
            warnings.append(
                f'Scan modes differ ({from_mode} -> {to_mode}); probe coverage is not directly comparable.'
            )

    from_has_hosts = _has_host_port_inventory(from_record)
    to_has_hosts = _has_host_port_inventory(to_record)
    if from_has_hosts and not to_has_hosts:
        warnings.append(
            'The TO report lacks recorded host port inventory (legacy archive); '
            'removed hosts or open ports may reflect missing archive metadata rather than closed ports.'
        )
    elif not from_has_hosts and to_has_hosts:
        warnings.append(
            'The FROM report lacks recorded host port inventory (legacy archive); '
            'newly listed hosts or open ports may have already been present.'
        )

    if warnings:
        return True, ' '.join(warnings)
    return False, None


def _diff_services(from_services, to_services):
    added = [to_services[k] for k in to_services.keys() - from_services.keys()]
    removed = [from_services[k] for k in from_services.keys() - to_services.keys()]
    for key in from_services.keys() & to_services.keys():
        before = from_services[key]
        after = to_services[key]
        if before.get('service') and after.get('service') and before['service'] != after['service']:
            removed.append(before)
            added.append(after)
    added.sort(key=_service_sort_key)
    removed.sort(key=_service_sort_key)
    return added, removed


def diff_reports(c, from_report=None, to_report=None):
    from_ref = validate_report_ref(from_report) if from_report is not None else 'previous'
    to_ref = validate_report_ref(to_report) if to_report is not None else 'latest'
    ordered_ids, resolve = _select_reports_for_diff(c['output_dir'], from_ref, to_ref)
    if from_report is None and to_report is None and len(ordered_ids) < 2:
        raise ValueError('At least two archived scan reports are required for default diff.')
    from_entry, from_is_latest = resolve(from_ref)
    to_entry, to_is_latest = resolve(to_ref)

    from_meta = report_metadata(from_entry, is_latest=from_is_latest)
    to_meta = report_metadata(to_entry, is_latest=to_is_latest)
    added, removed, changed = _diff_findings(from_entry['record'], to_entry['record'])

    from_hosts = _extract_hosts(from_entry['record'])
    to_hosts = _extract_hosts(to_entry['record'])
    hosts_added = sorted(to_hosts - from_hosts)
    hosts_removed = sorted(from_hosts - to_hosts)

    from_services = _extract_services(from_entry['record'])
    to_services = _extract_services(to_entry['record'])
    services_added, services_removed = _diff_services(from_services, to_services)

    warning, warning_message = _coverage_warning(from_meta, to_meta, from_entry['record'], to_entry['record'])
    escalated_count = sum(1 for item in changed if item['escalated'])
    has_new_or_escalated = any(_is_actionable(item) for item in added) or escalated_count > 0
    exit_code = 1 if has_new_or_escalated else 0

    return {
        'schema_version': 1,
        'command': 'diff',
        'status': 'bad' if exit_code == 1 else 'clean',
        'exit_code': exit_code,
        'from_report': from_meta,
        'to_report': to_meta,
        'coverage_warning': warning,
        'coverage_warning_message': warning_message,
        'findings': {
            'added': added,
            'removed': removed,
            'changed': changed,
        },
        'inventory': {
            'hosts_added': hosts_added,
            'hosts_removed': hosts_removed,
            'services_added': services_added,
            'services_removed': services_removed,
        },
        'summary': {
            'findings_added': len(added),
            'findings_removed': len(removed),
            'findings_changed': len(changed),
            'findings_escalated': escalated_count,
            'hosts_added': len(hosts_added),
            'hosts_removed': len(hosts_removed),
            'services_added': len(services_added),
            'services_removed': len(services_removed),
        },
    }


def format_history_table(result):
    reports = result['reports']
    if not reports:
        return 'No archived scan reports found.'
    headers = ('REPORT_ID', 'TIMESTAMP', 'MODE', 'COVERAGE', 'FINDINGS', 'HOSTS', 'SERVICES', 'LATEST')
    rows = [
        (
            item['report_id'],
            item['timestamp'],
            item['mode'] or '-',
            item['coverage'],
            str(item['findings_count']),
            str(item['hosts_count']),
            str(item['services_count']),
            '*' if item['is_latest'] else '',
        )
        for item in reports
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    lines = ['  '.join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip()]
    for row in rows:
        lines.append('  '.join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip())
    if result.get('truncated'):
        lines.append(f"Showing {len(reports)} of {result['total']} reports.")
    return '\n'.join(lines)


def _format_service(service):
    label = f"{service['host']}:{service['port']}/{service['protocol']}"
    extra = ' '.join(part for part in (service.get('service'), service.get('product'), service.get('version')) if part)
    return f'{label} ({extra})' if extra else label


def format_diff_text(result):
    lines = [f"Diff: {result['from_report']['report_id']} -> {result['to_report']['report_id']}"]
    if result['coverage_warning'] and result['coverage_warning_message']:
        lines.append(f"Warning: {result['coverage_warning_message']}")
    summary = result['summary']
    findings = result['findings']
    inventory = result['inventory']
    has_changes = any(summary.values())
    if not has_changes:
        lines.append('No finding or inventory differences.')
        return '\n'.join(lines)
    lines.append(
        f"Findings: +{summary['findings_added']} added, -{summary['findings_removed']} removed, "
        f"~{summary['findings_changed']} changed ({summary['findings_escalated']} escalated)"
    )
    for item in findings['added']:
        lines.append(f"  + [{item['level']}] {item['summary']}")
    for item in findings['removed']:
        lines.append(f"  - [{item['level']}] {item['summary']}")
    for item in findings['changed']:
        before_level = item['before']['level']
        after_level = item['after']['level']
        transition = f'{before_level} -> {after_level}' if before_level != after_level else after_level
        tag = ' (escalated)' if item['escalated'] else ''
        lines.append(f"  ~ [{transition}] {item['after']['summary']}{tag}")
    lines.append(
        f"Inventory: hosts +{summary['hosts_added']} / -{summary['hosts_removed']}, "
        f"services +{summary['services_added']} / -{summary['services_removed']}"
    )
    for host in inventory['hosts_added']:
        lines.append(f'  + host {host}')
    for host in inventory['hosts_removed']:
        lines.append(f'  - host {host}')
    for service in inventory['services_added']:
        lines.append(f'  + service {_format_service(service)}')
    for service in inventory['services_removed']:
        lines.append(f'  - service {_format_service(service)}')
    return '\n'.join(lines)
