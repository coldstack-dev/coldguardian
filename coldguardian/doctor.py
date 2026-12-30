"""Offline, read-only local readiness and configuration diagnostics."""
import errno
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

from . import feeds, history, wizard
from .baseline import approved_snapshot
from .report import JournalCorruption
from .scan import config


TOOL_TIMEOUT = 5
MAX_TOOL_OUTPUT_BYTES = 64 * 1024
MIN_PYTHON = (3, 11)

TOOL_SPECS = (
    ('nmap', True, ('--version',), (
        re.compile(r'(?i)\bNmap\s+version\s+([0-9]+(?:\.[0-9]+){1,3}(?:[a-zA-Z0-9._-]{0,16})?)'),
        re.compile(r'\b([0-9]+(?:\.[0-9]+){1,3})\b'),
    )),
    ('ip', True, ('-V',), (
        re.compile(r'(?i)\biproute2-([0-9a-zA-Z._-]{1,32})'),
        re.compile(r'\b([0-9]+(?:\.[0-9]+){1,3})\b'),
    )),
    ('ss', False, ('-V',), (
        re.compile(r'(?i)\biproute2-([0-9a-zA-Z._-]{1,32})'),
        re.compile(r'\b([0-9]+(?:\.[0-9]+){1,3})\b'),
    )),
    ('tailscale', False, ('--version',), (
        re.compile(r'(?m)^\s*v?([0-9]+(?:\.[0-9]+){1,3}(?:-[0-9a-zA-Z._-]{1,24})?)\b'),
        re.compile(r'\b([0-9]+(?:\.[0-9]+){1,3})\b'),
    )),
)
VERSION_COMMANDS = frozenset((name, *flags) for name, _, flags, _ in TOOL_SPECS)


def _extract_version(text, patterns):
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            return match.group(1)[:32]
    return None


def probe_tool(name, *, required, flags, patterns, timeout=TOOL_TIMEOUT):
    args = [name, *flags]
    if tuple(args) not in VERSION_COMMANDS:
        raise ValueError('version probe outside the allowlist')
    if not shutil.which(name):
        return {'required': required, 'status': 'missing', 'version': None}
    try:
        completed = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return {'required': required, 'status': 'missing', 'version': None}
    except (OSError, subprocess.SubprocessError):
        return {'required': required, 'status': 'error', 'version': None}
    if completed.returncode != 0:
        return {'required': required, 'status': 'error', 'version': None}
    raw_out = (completed.stdout or b'')[:MAX_TOOL_OUTPUT_BYTES]
    raw_err = (completed.stderr or b'')[:MAX_TOOL_OUTPUT_BYTES]
    combined = (
        raw_out.decode('utf-8', errors='replace')
        + '\n'
        + raw_err.decode('utf-8', errors='replace')
    )
    return {
        'required': required,
        'status': 'available',
        'version': _extract_version(combined, patterns),
    }


def probe_tools():
    version_info = sys.version_info
    py_version = f'{version_info[0]}.{version_info[1]}.{version_info[2]}'
    tools = {
        'python': {
            'required': True,
            'status': 'available' if tuple(version_info[:2]) >= MIN_PYTHON else 'unsupported',
            'version': py_version,
        },
    }
    for name, required, flags, patterns in TOOL_SPECS:
        tools[name] = probe_tool(name, required=required, flags=flags, patterns=patterns)
    return tools


def _validate_path_text(raw_path):
    if not isinstance(raw_path, (str, Path)):
        return None
    text = str(raw_path)
    if not text or '\x00' in text:
        return None
    try:
        text.encode('utf-8')
        os.fsencode(text)
    except (UnicodeError, ValueError):
        return None
    return text


def _open_dir_safe(raw_path, *, allow_relative=False):
    text = _validate_path_text(raw_path)
    if text is None:
        return 'corrupt', None
    absolute = text.startswith('/')
    if not absolute and not allow_relative:
        return 'corrupt', None
    segments = []
    for part in text.split('/'):
        if part == '':
            continue
        if part == '.' and allow_relative:
            continue
        if part in ('.', '..'):
            return 'corrupt', None
        segments.append(part)
    try:
        fd = os.open('/' if absolute else '.', os.O_RDONLY | os.O_DIRECTORY)
    except (OSError, ValueError, UnicodeError):
        return 'corrupt', None
    try:
        for segment in segments:
            try:
                next_fd = os.open(segment, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                os.close(fd)
                return 'missing', None
            except OSError as error:
                if error.errno == errno.ELOOP or (
                    error.errno == errno.ENOTDIR and history._is_symlink_entry(fd, segment)
                ):
                    os.close(fd)
                    return 'symlink_refused', None
                os.close(fd)
                return 'corrupt', None
            except (ValueError, UnicodeError):
                os.close(fd)
                return 'corrupt', None
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return 'present', fd


def _read_file_safe(dir_fd, name, *, max_bytes):
    if not isinstance(name, str) or _validate_path_text(name) is None:
        return 'corrupt', None
    if '/' in name or '\\' in name or name in ('.', '..'):
        return 'corrupt', None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return 'missing', None
    except OSError as error:
        if error.errno == errno.ELOOP:
            return 'symlink_refused', None
        return 'corrupt', None
    except (ValueError, UnicodeError):
        return 'corrupt', None
    try:
        with os.fdopen(fd, 'rb') as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return 'corrupt', None
            data = handle.read(max_bytes + 1)
    except (OSError, ValueError, UnicodeError):
        return 'corrupt', None
    if len(data) > max_bytes:
        return 'corrupt', None
    return 'present', data


def _inspect_config(config_path):
    explicit = config_path is not None and str(config_path) != ''
    source = 'explicit' if explicit else 'default'
    raw_path = _validate_path_text(config_path if explicit else wizard.setup_config())
    if raw_path is None or raw_path.endswith('/'):
        return {'status': 'invalid', 'source': source}, None, 'Invalid configuration path.'
    parent_str, sep, filename = raw_path.rpartition('/')
    if not filename or filename in ('.', '..'):
        return {'status': 'invalid', 'source': source}, None, 'Invalid configuration path.'
    if sep:
        parent_target = '/' if parent_str == '' else parent_str
        dir_status, dir_fd = _open_dir_safe(parent_target, allow_relative=not raw_path.startswith('/'))
        if dir_status == 'missing':
            return {'status': 'missing', 'source': source}, None, 'Configuration file not found.'
        if dir_status == 'symlink_refused':
            return (
                {'status': 'symlink_refused', 'source': source},
                None,
                'Configuration directory or an ancestor is a symlink.',
            )
        if dir_status != 'present':
            return {'status': 'invalid', 'source': source}, None, 'Configuration directory cannot be opened.'
    else:
        try:
            dir_fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            return {'status': 'invalid', 'source': source}, None, 'Configuration directory cannot be opened.'
    try:
        file_status, data = _read_file_safe(dir_fd, filename, max_bytes=history.MAX_CONFIG_BYTES)
    finally:
        os.close(dir_fd)
    if file_status == 'missing':
        return {'status': 'missing', 'source': source}, None, 'Configuration file not found.'
    if file_status == 'symlink_refused':
        return {'status': 'symlink_refused', 'source': source}, None, 'Configuration file cannot be a symlink.'
    if file_status != 'present':
        return {'status': 'invalid', 'source': source}, None, 'Configuration file could not be read.'
    try:
        settings = json.loads(data.decode('utf-8'))
        if not isinstance(settings, dict):
            return {'status': 'invalid', 'source': source}, None, 'Configuration must be a JSON object.'
        validated = config(settings)
    except (UnicodeDecodeError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return {'status': 'invalid', 'source': source}, None, 'Configuration file is invalid.'
    summary = {
        'status': 'valid',
        'source': source,
        'level': validated['level'],
        'feed_configured': validated.get('feed') is not None,
        'alerts_configured': bool(validated.get('alerts')),
        'host_watch': bool(validated.get('host_watch')),
        'fleet_hosts_count': len(validated.get('fleet_hosts', {})),
    }
    return summary, validated, None


def _inspect_baseline(dir_fd, c):
    status, data = _read_file_safe(dir_fd, 'baseline.json', max_bytes=history.MAX_REPORT_BYTES)
    if status != 'present':
        return status
    try:
        baseline = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return 'corrupt'
    if not isinstance(baseline, dict) or not isinstance(baseline.get('fingerprint'), str) or not isinstance(baseline.get('hosts'), dict):
        return 'corrupt'
    if baseline['fingerprint'] != c['_fingerprint']:
        return 'mismatch'
    try:
        approved_snapshot({'snapshot': dict(baseline, complete=True)}, c)
    except (ValueError, TypeError, KeyError):
        return 'corrupt'
    return 'present'


def _inspect_state_file(dir_fd):
    status, data = _read_file_safe(dir_fd, 'state.json', max_bytes=history.MAX_REPORT_BYTES)
    if status != 'present':
        return status
    try:
        state = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return 'corrupt'
    if not isinstance(state, dict):
        return 'corrupt'
    if 'checkpoints' in state and not isinstance(state['checkpoints'], dict):
        return 'corrupt'
    return 'present'


def _inspect_latest_report(dir_fd):
    try:
        md_fd = os.open('latest.md', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    except OSError as error:
        if error.errno == errno.ELOOP:
            return 'symlink_refused', None
        return 'corrupt', None
    else:
        try:
            if not stat.S_ISREG(os.fstat(md_fd).st_mode):
                return 'corrupt', None
        except OSError:
            return 'corrupt', None
        finally:
            os.close(md_fd)

    latest = None
    try:
        for entry in history._iter_journal_reports(dir_fd):
            key = (entry['created'], entry['report_id'])
            if latest is None or key > latest:
                latest = key
    except JournalCorruption:
        return 'corrupt', None
    except ValueError as error:
        if 'symlink' in str(error).lower():
            return 'symlink_refused', None
        return 'corrupt', None

    try:
        names = sorted(os.listdir(dir_fd))
    except OSError:
        return 'corrupt', None
    for name in names:
        if not name.endswith('.json'):
            continue
        stem = name[:-5]
        if not history.STAMP_RE.fullmatch(stem):
            continue
        try:
            stem_time = history.archive_time(stem)
        except ValueError:
            continue
        status, raw = _read_file_safe(dir_fd, name, max_bytes=history.MAX_REPORT_BYTES)
        if status == 'missing':
            continue
        if status != 'present':
            return status, None
        try:
            payload = json.loads(raw.decode('utf-8'))
            if not isinstance(payload, dict):
                return 'corrupt', None
            history._validate_findings_list(payload.get('findings'))
            created = (
                history._parse_optional_timestamp(payload.get('timestamp'), stem)
                if 'timestamp' in payload
                else stem_time
            )
        except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
            return 'corrupt', None
        key = (created, stem)
        if latest is None or key > latest:
            latest = key

    if latest is None:
        return 'missing', None
    return 'present', latest[1]


def _inspect_feed_cache(dir_fd, feed):
    if feed is None:
        return 'not_configured'
    if isinstance(feed, dict) and 'path' in feed and _validate_path_text(feed['path']) is None:
        return 'corrupt'
    try:
        source = feeds.source_id(feed)
    except (ValueError, TypeError, UnicodeError):
        return 'corrupt'
    if dir_fd is None:
        return 'missing'
    status, data = _read_file_safe(dir_fd, feeds.CACHE_NAME, max_bytes=feeds.MAX_BYTES)
    if status != 'present':
        return status
    try:
        cache = json.loads(data.decode('utf-8'))
        if not isinstance(cache, dict) or cache.get('source') != source:
            return 'corrupt'
        links, domains, updated_at = cache.get('links'), cache.get('domains'), cache.get('updated_at')
        age = time.time() - updated_at if type(updated_at) is int else -1
        if (
            age < 0
            or not isinstance(links, list)
            or not links
            or not all(isinstance(link, str) and feeds.url_key(link) == link for link in links)
            or not isinstance(domains, list)
            or not all(isinstance(domain, str) and feeds.domain_key(domain) == domain for domain in domains)
        ):
            return 'corrupt'
    except (UnicodeDecodeError, ValueError, TypeError, OverflowError, RecursionError):
        return 'corrupt'
    return 'stale' if age > feeds.MAX_AGE else 'present'


def run_doctor(config_path=None):
    errors = []
    warnings = []
    tools = probe_tools()

    for name, info in tools.items():
        if not info['required']:
            continue
        if info['status'] == 'missing':
            errors.append(f'Required tool {name} is missing.')
        elif info['status'] == 'unsupported':
            errors.append(f'Required tool {name} version is unsupported.')
        elif info['status'] != 'available':
            errors.append(f'Required tool {name} version probe failed.')

    config_info, validated, config_error = _inspect_config(config_path)
    if config_error is not None:
        errors.append(config_error)

    if validated is None:
        state_info = {
            'output_dir': 'unchecked',
            'baseline': 'unchecked',
            'state_file': 'unchecked',
            'latest_report': 'unchecked',
            'latest_report_id': None,
            'feed_cache': 'unchecked',
        }
    else:
        outdir_status, dir_fd = _open_dir_safe(validated['output_dir'], allow_relative=False)
        try:
            if outdir_status == 'present':
                baseline_status = _inspect_baseline(dir_fd, validated)
                state_status = _inspect_state_file(dir_fd)
                report_status, report_id = _inspect_latest_report(dir_fd)
                feed_status = _inspect_feed_cache(dir_fd, validated.get('feed'))
            elif outdir_status == 'missing':
                baseline_status = 'missing'
                state_status = 'missing'
                report_status, report_id = 'missing', None
                feed_status = _inspect_feed_cache(None, validated.get('feed'))
            else:
                baseline_status = 'unchecked'
                state_status = 'unchecked'
                report_status, report_id = 'unchecked', None
                feed_status = 'unchecked'
        finally:
            if dir_fd is not None:
                os.close(dir_fd)

        state_info = {
            'output_dir': outdir_status,
            'baseline': baseline_status,
            'state_file': state_status,
            'latest_report': report_status,
            'latest_report_id': report_id,
            'feed_cache': feed_status,
        }

        if outdir_status == 'symlink_refused':
            errors.append('Output directory or an ancestor is a symlink.')
        elif outdir_status == 'corrupt':
            errors.append('Output directory cannot be opened safely.')

        if baseline_status == 'symlink_refused':
            errors.append('Baseline file cannot be a symlink.')
        elif baseline_status == 'corrupt':
            errors.append('Baseline file is corrupt.')
        elif baseline_status == 'mismatch':
            warnings.append('Baseline fingerprint does not match the current configuration.')

        if state_status == 'symlink_refused':
            errors.append('State file cannot be a symlink.')
        elif state_status == 'corrupt':
            errors.append('State file is corrupt.')

        if report_status == 'symlink_refused':
            errors.append('Report file cannot be a symlink.')
        elif report_status == 'corrupt':
            errors.append('Saved scan report or alert journal is corrupt.')

        if feed_status == 'symlink_refused':
            errors.append('Feed cache file cannot be a symlink.')
        elif feed_status == 'corrupt':
            warnings.append('Local feed cache is corrupt.')
        elif feed_status == 'stale':
            warnings.append('Local feed cache is stale.')
        elif feed_status == 'missing':
            warnings.append('Local feed cache is missing.')

    if errors:
        exit_code = 2
    elif warnings:
        exit_code = 1
    else:
        exit_code = 0

    return {
        'schema_version': 1,
        'command': 'doctor',
        'ok': exit_code == 0,
        'exit_code': exit_code,
        'tools': tools,
        'config': config_info,
        'state': state_info,
        'warnings': warnings,
        'errors': errors,
    }


def format_doctor_text(result):
    status_label = 'OK' if result['exit_code'] == 0 else ('DEGRADED' if result['exit_code'] == 1 else 'FAILED')
    lines = [f"Coldguardian doctor: {status_label} (exit {result['exit_code']})", 'Tools:']
    for name, info in result['tools'].items():
        role = 'core' if info['required'] else 'optional'
        ver = f" ({info['version']})" if info.get('version') else ''
        lines.append(f"  {name}: {info['status']}{ver} [{role}]")
    cfg = result['config']
    cfg_extra = f" (level={cfg['level']})" if cfg.get('level') else ''
    lines.append(f"Config: {cfg['status']}{cfg_extra}")
    st = result['state']
    lines.append(
        'State: '
        f"output_dir={st['output_dir']}, baseline={st['baseline']}, "
        f"state_file={st['state_file']}, latest_report={st['latest_report']}, "
        f"feed_cache={st['feed_cache']}"
    )
    if result['warnings']:
        lines.append('Warnings:')
        lines.extend(f'  - {item}' for item in result['warnings'])
    if result['errors']:
        lines.append('Errors:')
        lines.extend(f'  - {item}' for item in result['errors'])
    return '\n'.join(lines)
