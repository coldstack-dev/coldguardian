"""Offline, deterministic SARIF 2.1.0 export of saved scan findings."""
from bisect import bisect_left
from collections import Counter
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import quote

from . import history
from .report import COVERAGE_MESSAGES, atomic_text, qualified_finding_id, safe_finding


SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json'
SEVERITIES = tuple(sorted(history.SEVERITY_RANKS, key=lambda name: (history.SEVERITY_RANKS[name], name)))
MAX_TEXT = 300
ATTACHED_PATH = (
    r'(?P<flag>(?<![\w-])-[A-Za-z0-9_-]+)[\\/]'
    r'|/(?=(?:applications|bin|boot|dev|etc|home|lib(?:32|64|x32)?|library|media|mnt|nix|opt'
    r'|private|proc|root|run|sbin|snap|srv|sys|system|tmp|users|usr|var|volumes)/++[^\\/])'
    r'|\\'
)
ABSOLUTE_PATH = re.compile(
    rf'(?:{ATTACHED_PATH}|(?:\b[A-Za-z]:|(?<![\w\\/]))[\\/]++[^\\/]++[\\/]++[^\\/]).*',
    re.IGNORECASE,
)
HOST_PATH = re.compile(
    rf'(?:{ATTACHED_PATH}|file:|\b[A-Za-z]:[\\/]|~[^\s~\\/]*+[\\/]|(?<![\w\\/])[\\/]).*',
    re.IGNORECASE,
)
DESCRIPTIONS = {
    'auth_failed': 'Failed sign-ins',
    'baseline_drift': 'Approved ports no longer observed open',
    'baseline_mismatch': 'Network reference does not match the configuration',
    'baseline_missing': 'No approved network reference',
    'baseline_scope_review': 'Network reference needs scope review',
    'coverage': 'Monitoring coverage gap',
    'dns_feed_match': 'DNS query matched the local threat feed',
    'dns_suffix': 'Configured DNS suffix match',
    'kev_match': 'Known exploited vulnerability match',
    'link_feed_hit': 'Known-bad link match',
    'login_burst': 'Failed sign-in burst',
    'new_device': 'New device on the network',
    'new_ports': 'New open TCP ports',
    'other': 'Additional finding that needs review',
    'peer_change': 'Tailscale peer change',
    'persistence_drift': 'Persistence file drift',
    'risky_service': 'Risky service',
    'tailscale_funnel': 'Public Tailscale Funnel',
    'tls_expiry': 'TLS certificate expiry',
    'upnp_mapping': 'UPnP port mapping',
}


def version():
    try:
        return metadata.version('coldguardian')
    except metadata.PackageNotFoundError:
        return '0'


def _clean(text, *, strict_paths=False):
    text = ''.join(char if char.isprintable() else ' ' for char in text)
    text = (HOST_PATH if strict_paths else ABSOLUTE_PATH).sub(r'\g<flag><redacted>', text)
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT - 3] + '...'


def _message(text):
    return _clean(text).replace('{', '{{').replace('}', '}}').replace('](', '] (')


def _level(severity):
    rank = history.SEVERITY_RANKS[severity]
    return 'error' if rank >= history.SEVERITY_RANKS['high'] else (
        'warning' if rank >= history.SEVERITY_RANKS['medium'] else 'note')


def _rule_id(item):
    category, check = item['category'], item['check']
    return category if check == category else f'{category}/{check}'


def _rule(item):
    category, check = item['category'], item['check']
    description = DESCRIPTIONS.get(category, category)
    if category == 'coverage':
        description = COVERAGE_MESSAGES.get(check, description)
    elif check != category:
        description += f': {check}'
    severity = history._finding_level({}, {'category': category})
    return {
        'id': _rule_id(item),
        'shortDescription': {'text': _message(description)},
        'defaultConfiguration': {'level': _level(severity)},
        'properties': {
            'severity': severity,
            'tags': sorted({category, 'coverage' if category in history.COVERAGE_CATEGORIES else 'security'}),
        },
    }


def _uri(item):
    target = next((item[key] for key in ('ip', 'host', 'node', 'network', 'client_ip') if key in item), 'local')
    uri = 'network/' + quote(_clean(target), safe='')
    return f"{uri}/{item['port']}" if 'port' in item else uri


def _result(raw, item, index, scan):
    finding_id = qualified_finding_id(scan, index) if scan else f'E{index + 1}'
    identity = history._canonical_json(history._finding_identity(item))
    fingerprint = hashlib.sha256(identity.encode()).hexdigest()[:32]
    return {
        'ruleId': _rule_id(item),
        'level': _level(item['level']),
        'message': {'text': _message(history._finding_summary(dict(raw, summary=None), safe_finding(raw)))},
        'locations': [{'physicalLocation': {
            'artifactLocation': {'uri': _uri(item)},
            'region': {'startLine': 1},
        }}],
        # GitHub matches alerts on primaryLocationLineHash only:
        # https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
        'partialFingerprints': {'coldguardianFinding/v1': fingerprint, 'primaryLocationLineHash': fingerprint},
        'properties': {
            'severity': item['level'],
            'finding_id': finding_id,
            'scan': scan or 'demo',
            **{key: item[key] for key in ('category', 'port', 'protocol') if key in item},
            **({'service': _clean(item['service'])} if 'service' in item else {}),
        },
    }


def _finding_entries(record, base):
    entries = [
        (raw, history._normalize_finding(raw), index) for index, raw in enumerate(record['findings'])
        if raw['category'] not in history.NON_FINDING_CATEGORIES
    ]
    if base is not None:
        added = Counter(map(history._canonical_json, history._diff_findings(base, record)[0]))
        new_entries = []
        for entry in entries:
            signature = history._canonical_json(entry[1])
            if added[signature]:
                added[signature] -= 1
                new_entries.append(entry)
        entries = new_entries
    return entries


def build(record, scan=None, *, base=None, min_severity=None, max_results=None, fits=None, properties=None):
    entries = _finding_entries(record, base)
    ranks = history.SEVERITY_RANKS
    if min_severity is not None:
        entries = [entry for entry in entries if ranks[entry[1]['level']] >= ranks[min_severity]]
    pairs = [(item, _result(raw, item, index, scan)) for raw, item, index in entries]
    pairs.sort(key=lambda pair: (
        -ranks[pair[0]['level']], pair[1]['ruleId'], history._canonical_json(pair[1]['locations']),
        history._canonical_json(pair[1]['partialFingerprints']), history._canonical_json(pair[0]),
    ))
    count = len(pairs[:max_results])

    def document(count):
        return _document(record, scan, pairs[:count], len(pairs), min_severity, properties)

    if fits is not None:
        count = bisect_left(range(1, count + 1), True, key=lambda size: not fits(document(size)))
    return document(count)


def _document(record, scan, shown, total, min_severity, properties):
    rules = {result['ruleId']: _rule(item) for item, result in shown}
    return {
        '$schema': SCHEMA,
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {
                'name': 'Coldguardian',
                'version': version(),
                'rules': [rules[key] for key in sorted(rules)],
            }},
            'results': [result for _, result in shown],
            'properties': {
                'scan': scan or 'demo',
                'incomplete': history._is_incomplete(record),
                'total_results': total,
                'returned_results': len(shown),
                'truncated': len(shown) < total,
                **({'min_severity': min_severity} if min_severity else {}),
                **(properties or {}),
            },
        }],
    }


def _require_finite(entry):
    try:
        json.dumps(entry['record'], allow_nan=False)
    except ValueError as error:
        raise ValueError(f"Corrupt archived report {entry['report_id']}: numbers must be finite.") from error


def _load_saved_reports(outdir, scan, diff_base):
    scan_ref = history.validate_report_ref('latest' if scan is None else scan)
    base_ref = None if diff_base is None else history.validate_report_ref(diff_base)
    _, resolve = history._select_reports_for_diff(outdir, base_ref or scan_ref, scan_ref)
    target = resolve(scan_ref)
    _require_finite(target[0])
    base = resolve(base_ref) if base_ref is not None else None
    if base is not None:
        _require_finite(base[0])
    return target, base


def export_saved(c, *, scan=None, diff_base=None, min_severity=None, max_results=None, fits=None):
    (entry, is_latest), prior = _load_saved_reports(c['output_dir'], scan, diff_base)
    base, properties = None, {}
    if prior is not None:
        base_entry, base_is_latest = prior
        base = base_entry['record']
        warning, message = history._coverage_warning(
            history.report_metadata(base_entry, is_latest=base_is_latest),
            history.report_metadata(entry, is_latest=is_latest), base, entry['record'])
        properties = {'diff_base': base_entry['report_id'], 'coverage_warning': warning}
        if warning:
            properties['coverage_warning_message'] = message
    return build(entry['record'], entry['report_id'], base=base, min_severity=min_severity,
                 max_results=max_results, fits=fits, properties=properties)


def serialize(document):
    return json.dumps(document, sort_keys=True, allow_nan=False) + '\n'


def write_output(raw_path, text):
    path = Path(raw_path)
    if not path.name or path.name == '..' or raw_path.endswith(('/', '/.')) or '\x00' in raw_path:
        raise ValueError('Invalid output path.')
    if path.parent == Path('.'):
        dir_fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
    else:
        dir_fd = history._open_dir_nofollow(path.parent, allow_relative=True, label='Output file directory')
    try:
        try:
            mode = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False).st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(mode):
                raise ValueError('Output path must be a regular file, not a symlink, directory or special file.')
        atomic_text(Path(f'/proc/self/fd/{dir_fd}') / path.name, text)
    except OSError as error:
        raise ValueError('Could not write the output file.') from error
    finally:
        os.close(dir_fd)
