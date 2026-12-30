"""Read-only MCP server over stdio (newline-delimited and Content-Length JSON-RPC 2.0) for local Coldguardian results."""
import argparse
from bisect import bisect_left
from contextlib import redirect_stdout, suppress
import errno
import io
import json
import os
from pathlib import Path
import re
import sys

from . import cli, doctor, feeds, gate, history, notify, sarif
from .report import COVERAGE_MESSAGES, DNS_TELEMETRY, REPORT_OBSERVATIONS, journal_rows, saved_finding, scan_document
from .sarif import version
from .scan import config


PROTOCOLS = ('2025-06-18', '2025-03-26', '2024-11-05')
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 256 * 1024
MAX_HEADER_BYTES = 8 * 1024
MAX_HEADER_LINES = 32
MAX_CONTENT_LENGTH_DIGITS = 20
MAX_FINDINGS = 200
MAX_REPORTS = 200
MAX_SARIF_RESULTS = 100
MAX_TOOL_RESULT_BYTES = MAX_RESPONSE - 8 * 1024
MAX_SARIF_BYTES = MAX_TOOL_RESULT_BYTES
READ_ONLY = {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False}
FINDING_ID = re.compile(r'(?:[0-9]{8}T[0-9]{6}\.[0-9]{6}Z:)?E[1-9][0-9]{0,5}')
REPORT_REF = re.compile(r'(?:latest|previous|[0-9]{8}T[0-9]{6}\.[0-9]{6}Z)')
FRAMED_START_RE = re.compile(rb'(?i)^(?:content-length|content-type)[ \t]*:')
HEADER_LINE_RE = re.compile(rb'^[A-Za-z][A-Za-z0-9-]*[ \t]*:[^\r\n]*\r?\n$')
CONTENT_LENGTH_SYNC_RE = re.compile(rb'(?i)content-length[ \t]*:[ \t]*[0-9]+[ \t]*\r?\n')
_HOME_PATH_RE = re.compile(r'(?:/home|/Users)/[^\s\'",;:)}\\>]+')

TOOLS = [
    {'name': 'guardian_status', 'title': 'Coldguardian status',
     'description': 'Configuration validity, scan freshness, coverage, saved fleet host-watch status and the latest saved scan verdict. Reads local files only.',
     'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}},
    {'name': 'guardian_doctor', 'title': 'Coldguardian doctor',
     'description': 'Offline read-only readiness diagnostic of local prerequisites, configuration, and saved state. Makes no network requests and writes no files.',
     'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}},
    {'name': 'list_findings', 'title': 'List saved findings',
     'description': 'Findings from the latest saved scan, with finding IDs. Routine observations are left out unless asked for.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'properties': {
         'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_FINDINGS, 'default': 50},
         'include_observations': {'type': 'boolean', 'default': False}}}},
    {'name': 'explain_finding', 'title': 'Explain a saved finding',
     'description': 'One saved finding with its plain-language summary. Does not call the local model; use `coldguardian explain` for that.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'required': ['finding_id'], 'properties': {
         'finding_id': {'type': 'string', 'pattern': '^' + FINDING_ID.pattern + '$'}}}},
    {'name': 'check_link', 'title': 'Check a link',
     'description': 'Check a URL against the local threat-feed cache. Makes no network request.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'required': ['url'], 'properties': {
         'url': {'type': 'string', 'minLength': 1, 'maxLength': 2048}}}},
    {'name': 'list_reports', 'title': 'List archived scan reports',
     'description': 'List saved archived scan reports newest-first with per-report metadata. Reads local files only.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'properties': {
         'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_REPORTS, 'default': history.DEFAULT_LIMIT},
         'config': {'type': 'string', 'minLength': 1, 'maxLength': 1024}}}},
    {'name': 'diff_reports', 'title': 'Diff archived scan reports',
     'description': 'Compare two saved archived scan reports (default previous -> latest) and return finding and inventory diffs plus coverage warnings. Reads local files only.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'properties': {
         'from_report': {'type': 'string', 'pattern': '^' + REPORT_REF.pattern + '$', 'minLength': 1, 'maxLength': 64},
         'to_report': {'type': 'string', 'pattern': '^' + REPORT_REF.pattern + '$', 'minLength': 1, 'maxLength': 64},
         'config': {'type': 'string', 'minLength': 1, 'maxLength': 1024}}}},
    {'name': 'guardian_sarif', 'title': 'Export findings as SARIF',
     'description': 'SARIF 2.1.0 document for a saved scan (default latest), for findings added since diff_base, or for the built-in demo findings. Highest severity first; runs[0].properties reports total_results, returned_results and truncated. Fewer than max_results are returned when needed to stay under the response size limit. Reads local files only.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'properties': {
         'scan': {'type': 'string', 'pattern': '^' + REPORT_REF.pattern + '$', 'minLength': 1, 'maxLength': 64},
         'diff_base': {'type': 'string', 'pattern': '^' + REPORT_REF.pattern + '$', 'minLength': 1, 'maxLength': 64},
         'min_severity': {'type': 'string', 'enum': list(sarif.SEVERITIES)},
         'demo': {'type': 'boolean', 'default': False},
         'max_results': {'type': 'integer', 'minimum': 1, 'maximum': MAX_SARIF_RESULTS, 'default': 50}}}},
    {'name': 'guardian_gate', 'title': 'Evaluate the offline policy gate',
     'description': 'Check a saved scan or demo against a finding policy. Returns a pass or fail verdict, full counts, and a bounded list of matching findings. Reads local files only.',
     'inputSchema': {'type': 'object', 'additionalProperties': False, 'properties': {
         'scan': {'type': 'string', 'pattern': '^' + REPORT_REF.pattern + '$', 'minLength': 1, 'maxLength': 64},
         'diff_base': {'type': 'string', 'pattern': '^' + REPORT_REF.pattern + '$', 'minLength': 1, 'maxLength': 64},
         'demo': {'type': 'boolean', 'default': False},
         'fail_on': {'type': 'string', 'enum': list(sarif.SEVERITIES), 'default': gate.DEFAULT_FAIL_ON},
         'max_findings': {'type': 'integer', 'minimum': 0, 'default': 0},
         'ignore_rules': {'type': 'array', 'default': [], 'items': {
             'type': 'string', 'pattern': '^' + gate.RULE_SELECTOR.pattern + '$'}},
         'ignore_approved': {'type': 'boolean', 'default': False},
         'max_violations': {'type': 'integer', 'minimum': 1, 'maximum': gate.MAX_VIOLATIONS,
                            'default': gate.DEFAULT_MAX_VIOLATIONS}}}},
]


class InvalidParams(ValueError):
    pass


def _sanitize_error_message(text):
    return _HOME_PATH_RE.sub('<redacted>', text)[:300]


def arguments(name, raw):
    if not isinstance(raw, dict):
        raise InvalidParams('arguments must be an object')
    schema = next(tool['inputSchema'] for tool in TOOLS if tool['name'] == name)
    unknown = set(raw) - set(schema['properties'])
    missing = set(schema.get('required', ())) - set(raw)
    if unknown or missing:
        if name == 'guardian_gate':
            raise InvalidParams('unknown gate arguments')
        raise InvalidParams('unknown or missing arguments: ' + ', '.join(sorted(unknown | missing)))
    values = {}
    for key, rule in schema['properties'].items():
        if key not in raw and 'default' not in rule:
            continue
        value = raw[key] if key in raw else rule['default']
        if rule['type'] == 'integer':
            minimum, maximum = rule['minimum'], rule.get('maximum')
            if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
                bounds = f'at least {minimum}' if maximum is None else f'from {minimum} to {maximum}'
                raise InvalidParams(f'{key} must be an integer {bounds}')
        if rule['type'] == 'array' and not (
            isinstance(value, list) and all(isinstance(item, str) and re.fullmatch(rule['items']['pattern'], item)
                                            for item in value)
        ):
            raise InvalidParams(f'{key} must be a list of valid rule IDs')
        if rule['type'] == 'boolean' and type(value) is not bool:
            raise InvalidParams(f'{key} must be true or false')
        if rule['type'] == 'string' and not (isinstance(value, str) and 1 <= len(value) <= rule.get('maxLength', 64)):
            raise InvalidParams(f'{key} must be a short string')
        if 'enum' in rule and value not in rule['enum']:
            raise InvalidParams(f'{key} must be one of: ' + ', '.join(rule['enum']))
        values[key] = value
    if 'finding_id' in values and not FINDING_ID.fullmatch(values['finding_id']):
        raise InvalidParams('finding_id must look like E2 or 20260101T000000.000000Z:E2')
    if 'config' in values and ('\x00' in values['config'] or not Path(values['config']).is_absolute()):
        raise InvalidParams('config must be an absolute file path')
    if values.get('demo') and ('scan' in values or 'diff_base' in values):
        raise InvalidParams('demo cannot be combined with scan or diff_base')
    for key in ('from_report', 'to_report', 'scan', 'diff_base'):
        if key in values:
            try:
                history.validate_report_ref(values[key])
            except ValueError as problem:
                raise InvalidParams(f'{key} must be latest, previous, or a valid report timestamp') from problem
    return values


def captured(function, *args):
    with redirect_stdout(io.StringIO()) as output:
        code = function(*args)
    return code, json.loads(output.getvalue())


def latest_scan(c):
    latest = None
    for row, _ in journal_rows(Path(c['output_dir'])):
        if row['findings'] and row['findings'][0]['category'] == 'scan_summary':
            latest = row
    return None if latest is None else scan_document(latest['findings'], None, c['level'], latest)


def guardian_status(path, _):
    _, result = captured(cli.status_command, argparse.Namespace(config=path, json=True))
    if result['status'] != 'failed':
        document = latest_scan(config(json.loads(Path(path).read_text())))
        result['latest_scan'] = None if document is None else {
            key: document[key] for key in ('timestamp', 'status', 'exit_code')
        } | {'finding_count': len(document['findings'])}
    return result


def guardian_doctor(path, _):
    return doctor.run_doctor(path or None)


def list_findings(path, args):
    document = latest_scan(config(json.loads(Path(path).read_text())))
    if document is None:
        return {'status': 'no_scan', 'findings': []}
    hidden = set() if args['include_observations'] else REPORT_OBSERVATIONS | DNS_TELEMETRY
    shown = [item for item in document['findings'] if item['category'] not in hidden]
    return {key: document[key] for key in ('timestamp', 'status', 'exit_code', 'level')} | {
        'total': len(shown), 'truncated': len(shown) > args['limit'], 'findings': shown[:args['limit']],
    }


def explain_finding(path, args):
    c = config(json.loads(Path(path).read_text()))
    row, key, raw = saved_finding(Path(c['output_dir']), args['finding_id'])
    item = scan_document(row['findings'], None, c['level'], row)['findings'][int(key[1:]) - 1]
    summary = next((slot['text'] for slot in notify.notification_items([raw]).values()), None)
    return {'finding': item, 'summary': summary or COVERAGE_MESSAGES.get(item.get('component')),
            'next_step': f"For a local-model explanation run: coldguardian explain {item['finding_id']}"}


def check_link(path, args):
    namespace = argparse.Namespace(config=path, url=args['url'], json=True, feed_command='check-link')
    code, result = captured(feeds.run_command, namespace)
    return dict(result, exit_code=code)


def list_reports(path, args):
    c = history.read_config_file(path)
    return history.list_reports(c, limit=args['limit'], max_limit=MAX_REPORTS)


def diff_reports(path, args):
    c = history.read_config_file(path)
    return history.diff_reports(c, from_report=args.get('from_report'), to_report=args.get('to_report'))


def _sarif_fits(document):
    return len(encoded(tool_result(document, False))) <= MAX_SARIF_BYTES


def guardian_sarif(path, args):
    if args['demo']:
        return sarif.build({'findings': cli.DEMO_FINDINGS}, min_severity=args.get('min_severity'),
                           max_results=args['max_results'], fits=_sarif_fits)
    return sarif.export_saved(history.read_config_file(path), scan=args.get('scan'), diff_base=args.get('diff_base'),
                              min_severity=args.get('min_severity'), max_results=args['max_results'],
                              fits=_sarif_fits)


def guardian_gate(path, args):
    result = gate.evaluate(path, **args)
    violations = result['violations']

    def with_limit(count):
        return dict(result, violations=violations[:count], truncated=count < result['total_violations'])

    def too_large(count):
        return len(encoded(tool_result(with_limit(count), False))) > MAX_TOOL_RESULT_BYTES

    if too_large(len(violations)):
        count = bisect_left(range(1, len(violations) + 1), True, key=too_large)
        return with_limit(count)
    return result


HANDLERS = {'guardian_status': guardian_status, 'guardian_doctor': guardian_doctor,
            'list_findings': list_findings, 'explain_finding': explain_finding,
            'check_link': check_link, 'list_reports': list_reports,
            'diff_reports': diff_reports, 'guardian_sarif': guardian_sarif, 'guardian_gate': guardian_gate}


def call_tool(path, params):
    name = params.get('name')
    if name not in HANDLERS:
        raise InvalidParams('unknown tool')
    args = arguments(name, params.get('arguments', {}))
    try:
        effective_path = args.get('config') or path
        if name != 'guardian_doctor' and not args.get('demo') and not effective_path:
            raise ValueError('Missing configuration. Pass --config or run coldguardian setup.')
        result, failed = HANDLERS[name](effective_path, args), False
    except (BrokenPipeError, KeyboardInterrupt, SystemExit):
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as err:
        result, failed = {'status': 'failed', 'error_type': type(err).__name__}, True
        if isinstance(err, ValueError) and not isinstance(err, UnicodeError):
            result['message'] = (sarif._clean(str(err), strict_paths=True) if name == 'guardian_gate'
                                 else _sanitize_error_message(str(err)))
    return tool_result(result, failed)


def tool_result(result, failed):
    return {'content': [{'type': 'text', 'text': json.dumps(result, sort_keys=True)}],
            'structuredContent': result, 'isError': failed}


def request_id(message):
    ident = message.get('id') if isinstance(message, dict) else None
    return ident if type(ident) in (int, str) and len(str(ident)) <= 128 else None


def handle(path, message):
    ident = request_id(message)
    if not isinstance(message, dict) or message.get('jsonrpc') != '2.0' or not isinstance(message.get('method'), str):
        return error(ident, -32600, 'Invalid Request')
    if 'id' not in message:
        return None
    method, params = message['method'], message.get('params', {})
    if ident is None or not isinstance(params, dict):
        return error(ident, -32600, 'Invalid Request')
    try:
        if method == 'initialize':
            requested = params.get('protocolVersion')
            result = {'protocolVersion': requested if requested in PROTOCOLS else PROTOCOLS[0],
                      'capabilities': {'tools': {'listChanged': False}},
                      'serverInfo': {'name': 'coldguardian', 'version': version()},
                      'instructions': 'Read-only Coldguardian results. These tools never scan, approve, notify or write files.'}
        elif method == 'ping':
            result = {}
        elif method == 'tools/list':
            result = {'tools': [dict(tool, annotations=READ_ONLY) for tool in TOOLS]}
        elif method == 'tools/call':
            try:
                result = call_tool(path, params)
            except InvalidParams as problem:
                return error(ident, -32602, str(problem))
        else:
            return error(ident, -32601, 'Method not found')
    except (BrokenPipeError, KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        return error(ident, -32603, 'Internal error')
    return {'jsonrpc': '2.0', 'id': ident, 'result': result}


def error(ident, code, message):
    return {'jsonrpc': '2.0', 'id': ident, 'error': {'code': code, 'message': message}}


def encoded(response, *, framed=False):
    body = json.dumps(response, sort_keys=True).encode('utf-8')
    if framed:
        return f'Content-Length: {len(body)}\r\n\r\n'.encode('ascii') + body
    return body + b'\n'


def frame(response, *, framed=False):
    data = encoded(response, framed=framed)
    if len(data) <= MAX_RESPONSE:
        return data
    if 'content' in response.get('result', {}):
        bounded = dict(response, result=tool_result({'status': 'failed', 'error_type': 'ResultTooLarge'}, True))
    else:
        bounded = error(response.get('id'), -32603, 'Response too large')
    return encoded(bounded, framed=framed)


class _FrameStream:
    def __init__(self, reader):
        self._reader = reader
        self._buf = bytearray()

    def unread(self, data):
        if data:
            self._buf[:0] = data

    def readline(self, limit):
        if self._buf:
            idx = self._buf.find(b'\n', 0, limit)
            if idx != -1:
                out = bytes(self._buf[:idx + 1])
                del self._buf[:idx + 1]
                return out
            if len(self._buf) >= limit:
                out = bytes(self._buf[:limit])
                del self._buf[:limit]
                return out
            head = bytes(self._buf)
            self._buf.clear()
            tail = self._reader.readline(limit - len(head))
            return head + tail
        return self._reader.readline(limit)

    def read_exact(self, count):
        if count <= 0:
            return b''
        chunks = []
        remaining = count
        if self._buf:
            take = min(len(self._buf), remaining)
            chunks.append(bytes(self._buf[:take]))
            del self._buf[:take]
            remaining -= take
        while remaining > 0:
            chunk = self._reader.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b''.join(chunks)


def _is_stdout_fd(stream):
    if stream is sys.stdout or stream is getattr(sys.stdout, 'buffer', None):
        return True
    try:
        return stream.fileno() == 1
    except (AttributeError, OSError, io.UnsupportedOperation, ValueError):
        return False


def _silence_broken_stdout(writer):
    if not _is_stdout_fd(writer):
        return
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull_fd, 1)
    except OSError:
        pass
    finally:
        os.close(devnull_fd)
    with suppress(OSError, ValueError):
        sys.stdout.flush()


def _write_response(writer, response, *, framed):
    try:
        writer.write(frame(response, framed=framed))
        writer.flush()
    except BrokenPipeError:
        _silence_broken_stdout(writer)
        return False
    except OSError as exc:
        if exc.errno == errno.EPIPE:
            _silence_broken_stdout(writer)
            return False
        raise
    return True


def _resync_framed(stream):
    carry = b''
    while True:
        chunk = stream.readline(MAX_HEADER_BYTES)
        if not chunk:
            return False
        window = carry + chunk
        match = CONTENT_LENGTH_SYNC_RE.search(window)
        if match:
            stream.unread(window[match.start():])
            return True
        carry = b'' if chunk.endswith(b'\n') else window[-64:]


def _read_framed_message(stream, first_line):
    if len(first_line) > MAX_HEADER_BYTES:
        match = CONTENT_LENGTH_SYNC_RE.search(first_line[1:])
        if match:
            stream.unread(first_line[1 + match.start():])
            return 'error', error(None, -32600, 'Request too large'), False
        if not first_line.endswith(b'\n'):
            stream.unread(first_line[-64:])
        return 'error', error(None, -32600, 'Request too large'), True
    if not first_line.endswith(b'\n'):
        return 'eof', None, False

    headers = [first_line]
    while len(headers) < MAX_HEADER_LINES:
        nxt = stream.readline(MAX_HEADER_BYTES + 1)
        if not nxt:
            return 'eof', None, False
        if nxt in (b'\r\n', b'\n'):
            break
        if len(nxt) > MAX_HEADER_BYTES:
            match = CONTENT_LENGTH_SYNC_RE.search(nxt)
            if match:
                stream.unread(nxt[match.start():])
                return 'error', error(None, -32600, 'Request too large'), False
            if not nxt.endswith(b'\n'):
                stream.unread(nxt[-64:])
            return 'error', error(None, -32600, 'Request too large'), True
        if not HEADER_LINE_RE.fullmatch(nxt):
            match = CONTENT_LENGTH_SYNC_RE.search(nxt)
            if match:
                stream.unread(nxt[match.start():])
                return 'error', error(None, -32600, 'Invalid Request'), False
            return 'error', error(None, -32600, 'Invalid Request'), True
        headers.append(nxt)
    else:
        return 'error', error(None, -32600, 'Request too large'), True

    content_lengths = []
    for hline in headers:
        if not HEADER_LINE_RE.fullmatch(hline):
            return 'error', error(None, -32600, 'Invalid Request'), True
        name, _, value = hline.partition(b':')
        if name.strip().lower() == b'content-length':
            content_lengths.append(value.strip())

    if not content_lengths:
        return 'error', error(None, -32600, 'Missing Content-Length'), True
    if len(content_lengths) > 1:
        return 'error', error(None, -32600, 'Conflicting Content-Length'), True

    raw_len = content_lengths[0]
    if not re.fullmatch(rb'[0-9]+', raw_len):
        return 'error', error(None, -32600, 'Invalid Content-Length'), True
    if len(raw_len) > MAX_CONTENT_LENGTH_DIGITS:
        return 'error', error(None, -32600, 'Request too large'), True

    length = int(raw_len)
    if length > MAX_REQUEST:
        return 'error', error(None, -32600, 'Request too large'), True

    body = stream.read_exact(length)
    if len(body) < length:
        return 'eof', None, False
    return 'body', body, False


def _dispatch_body(path, raw_body):
    try:
        message = json.loads(raw_body)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return 'parse_error', error(None, -32700, 'Parse error')
    try:
        return 'ok', handle(path, message)
    except (BrokenPipeError, KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        return 'ok', error(request_id(message), -32603, 'Internal error')


def serve(path, reader, writer):
    stream = _FrameStream(reader)
    resyncing = False
    last_framed = False
    try:
        while True:
            if resyncing:
                if not _resync_framed(stream):
                    return 0
                resyncing = False

            line = stream.readline(MAX_REQUEST + 1)
            if not line:
                return 0

            if FRAMED_START_RE.match(line):
                last_framed = True
                kind, payload, needs_resync = _read_framed_message(stream, line)
                if kind == 'eof':
                    return 0
                if kind == 'error':
                    if not _write_response(writer, payload, framed=True):
                        return 0
                    resyncing = needs_resync
                    continue
                status, response = _dispatch_body(path, payload)
                if response is not None and not _write_response(writer, response, framed=True):
                    return 0
                if status == 'parse_error':
                    resyncing = True
                continue

            if len(line) > MAX_REQUEST:
                rest = line
                while rest and not rest.endswith(b'\n'):
                    rest = stream.readline(MAX_REQUEST)
                if not _write_response(writer, error(None, -32600, 'Request too large'), framed=False):
                    return 0
                continue

            if not line.strip():
                continue

            status, response = _dispatch_body(path, line)
            if status == 'parse_error' and last_framed:
                match = CONTENT_LENGTH_SYNC_RE.search(line)
                if match:
                    stream.unread(line[match.start():])
                    if not _write_response(writer, response, framed=True):
                        return 0
                    continue
            last_framed = False
            if response is not None and not _write_response(writer, response, framed=False):
                return 0
    except BrokenPipeError:
        _silence_broken_stdout(writer)
        return 0
    except OSError as exc:
        if exc.errno == errno.EPIPE:
            _silence_broken_stdout(writer)
            return 0
        raise
