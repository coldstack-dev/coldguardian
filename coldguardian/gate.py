"""Evaluate saved scan findings against an offline policy."""
from collections import Counter
from datetime import datetime, timedelta
import json
import os
import re

from . import history, notify, sarif
from .baseline import approved_snapshot
from .report import archive_time, qualified_finding_id, safe_finding
from .scan import finding


DEFAULT_FAIL_ON = 'high'
DEFAULT_MAX_VIOLATIONS = 50
MAX_VIOLATIONS = 100
RULE_SELECTOR = re.compile(r'[a-z0-9][a-z0-9_-]{0,62}(?:/[a-z0-9][a-z0-9_-]{0,62})?')
APPROVAL_ID = re.compile(r'([0-9]{8}T[0-9]{6}\.[0-9]{6}Z):E[1-9][0-9]*')
DEMO_FINDINGS = (
    finding('scan_summary', host_count=4, network_complete=True, log_sources=0, log_coverage_complete=True),
    finding('new_device', ip='192.168.1.23'),
    finding('new_ports', ip='192.168.1.23', ports=[22, 8080]),
)


def _valid_approval(entry):
    ident, reason, stamp = (entry.get(key) for key in ('finding_id', 'reason', 'timestamp'))
    if not (isinstance(ident, str) and (match := APPROVAL_ID.fullmatch(ident))
            and isinstance(reason, str) and reason.strip() and isinstance(stamp, str)):
        return False
    try:
        archive_time(match[1])
        return datetime.fromisoformat(stamp).utcoffset() == timedelta(0)
    except ValueError:
        return False


def _approved_findings(c):
    fd = history._open_output_dir(c['output_dir'])
    if fd is None:
        return set()
    try:
        data = history._read_regular_file(fd, 'baseline.json')
    except ValueError as error:
        raise ValueError(f'Could not read the approval store. {error}') from error
    finally:
        os.close(fd)
    if data is None:
        return set()
    try:
        saved = json.loads(data)
        json.dumps(saved, allow_nan=False)
        if not isinstance(saved, dict) or not isinstance(saved.get('fingerprint'), str):
            raise ValueError('Missing baseline fingerprint.')
        if saved['fingerprint'] != c['_fingerprint']:
            return set()
        baseline = approved_snapshot({'snapshot': dict(saved, complete=True)}, c)
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        raise ValueError('Corrupt approval store.') from error
    return {history._canonical_json(entry['finding']) for entry in baseline.get('approvals', ())
            if _valid_approval(entry)}


def _violation(raw, item, index, scan):
    result = {
        'finding_id': qualified_finding_id(scan, index) if scan else f'E{index + 1}',
        'rule_id': sarif._rule_id(item),
        'category': item['category'],
        'severity': item['level'],
        'summary': history._finding_summary(dict(raw, summary=None), safe_finding(raw)),
        **{key: item[key] for key in ('ip', 'port', 'host', 'service', 'protocol') if key in item},
    }
    return {key: sarif._clean(value, strict_paths=True) if isinstance(value, str) else value
            for key, value in result.items()}


def evaluate(config_path, *, scan=None, diff_base=None, demo=False, fail_on=DEFAULT_FAIL_ON,
             max_findings=0, ignore_rules=(), ignore_approved=False, max_violations=DEFAULT_MAX_VIOLATIONS):
    if type(max_findings) is not int or max_findings < 0:
        raise ValueError('Maximum findings must be a non-negative integer.')
    if any(not isinstance(rule, str) or not RULE_SELECTOR.fullmatch(rule) for rule in ignore_rules):
        raise ValueError('Ignored rules must be category IDs, check IDs, or category/check IDs.')
    ignored_rules = set(ignore_rules)
    approved = set()
    if demo:
        record, base = {'findings': DEMO_FINDINGS}, None
    else:
        if not config_path:
            raise ValueError('Missing configuration.')
        try:
            c = history.read_config_file(config_path)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
            raise ValueError('Could not read a valid configuration for the gate.') from error
        (entry, _), prior = sarif._load_saved_reports(c['output_dir'], scan, diff_base)
        scan, record = entry['report_id'], entry['record']
        if prior is None:
            base = None
        else:
            diff_base, base = prior[0]['report_id'], prior[0]['record']
        if ignore_approved:
            approved = _approved_findings(c)

    ranks = history.SEVERITY_RANKS
    risky_hosts = notify.risky_service_hosts(record['findings']) if approved else set()
    entries = sarif._finding_entries(record, base)
    by_severity = Counter(item['level'] for _, item, _ in entries)
    ignored = 0
    matches = []
    for raw, item, index in entries:
        if (ignored_rules.intersection((item['category'], item['check'], sarif._rule_id(item)))
                or (approved and notify.approval_can_suppress(item, raw.get('delivery_class'), risky_hosts)
                    and history._canonical_json(safe_finding(raw)) in approved)):
            ignored += 1
        elif ranks[item['level']] >= ranks[fail_on]:
            matches.append((raw, item, index))
    matches.sort(key=lambda entry: (-ranks[entry[1]['level']], sarif._rule_id(entry[1]), entry[2]))
    passed = len(matches) <= max_findings
    return {
        'schema_version': 1,
        'command': 'gate',
        'exit_code': 0 if passed else 1,
        'passed': passed,
        'status': 'pass' if passed else 'fail',
        'scan': scan,
        'diff_base': diff_base,
        'demo': demo,
        'policy': {'fail_on': fail_on, 'max_findings': max_findings, 'ignore_rules': sorted(ignored_rules),
                   'ignore_approved': ignore_approved},
        'summary': {'evaluated_findings': len(entries), 'ignored_findings': ignored,
                    'matching_findings': len(matches),
                    'by_severity': {level: by_severity[level] for level in sarif.SEVERITIES}},
        'violations': [_violation(raw, item, index, scan) for raw, item, index in matches[:max_violations]],
        'total_violations': len(matches),
        'truncated': len(matches) > max_violations,
    }
