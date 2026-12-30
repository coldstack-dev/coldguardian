import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from coldguardian import cli, history, mcp, sarif, scan
from coldguardian.report import COVERAGE_MESSAGES
from test_history_diff import STAMP_1, STAMP_2, STAMP_3, _journal_row, _summary
from test_model import scan_settings


HOST = '192.168.247.3'
HOME_PATH = '/home/' + 'someone/private.pem'


def device(last, **extra):
    return {'category': 'new_device', 'ip': f'192.168.247.{last}', **extra}


class SarifExportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.root / 'reports'
        self.out.mkdir(mode=0o700)
        self.config_path = self.root / 'config.json'
        self.config_path.write_text(json.dumps(scan_settings(self.out, level='medium')))
        self.enterContext(patch('socket.socket', side_effect=AssertionError('unexpected socket')))
        self.enterContext(patch('subprocess.Popen', side_effect=AssertionError('unexpected subprocess')))
        self.enterContext(patch.object(scan, 'scan', side_effect=AssertionError('unexpected scan')))

    def write_journal(self, *rows):
        (self.out / 'alerts.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in rows))

    def run_cli(self, *args, config=True):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = cli.main(['export', *args, *(['--config', str(self.config_path)] if config else [])])
            except SystemExit as exited:
                code = exited.code
        return code, stdout.getvalue(), stderr.getvalue()

    def export(self, *args, **kwargs):
        code, text, error = self.run_cli(*args, **kwargs)
        self.assertEqual((code, error), (0, ''))
        document = json.loads(text)
        self.assert_sarif(document)
        return document['runs'][0]

    def assert_fails(self, *args):
        code, text, error = self.run_cli(*args)
        self.assertEqual((code, text), (2, ''))
        self.assertTrue(error.strip())
        self.assertNotIn('Traceback', error)
        return error

    def rpc(self, arguments=None, *, path=None):
        message = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                   'params': {'name': 'guardian_sarif', 'arguments': arguments or {}}}
        output = io.BytesIO()
        config = str(self.config_path) if path is None else path
        self.assertEqual(mcp.serve(config, io.BytesIO(json.dumps(message).encode() + b'\n'), output), 0)
        self.assertLessEqual(len(output.getvalue()), mcp.MAX_RESPONSE)
        return json.loads(output.getvalue())

    def tool(self, arguments=None, *, path=None):
        result = self.rpc(arguments, path=path)['result']
        self.assertEqual(json.loads(result['content'][0]['text']), result['structuredContent'])
        return result['isError'], result['structuredContent']

    def snapshot_tree(self):
        return {p: (p.lstat().st_mode, p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for p in sorted(self.root.rglob('*'))}

    def assert_sarif(self, document):
        self.assertEqual(set(document), {'$schema', 'version', 'runs'})
        self.assertEqual(document['$schema'], 'https://json.schemastore.org/sarif-2.1.0.json')
        self.assertEqual(document['version'], '2.1.0')
        [run] = document['runs']
        driver = run['tool']['driver']
        self.assertEqual(driver['name'], 'Coldguardian')
        self.assertTrue(driver['version'])
        rule_ids = [rule['id'] for rule in driver['rules']]
        self.assertEqual(rule_ids, sorted(set(rule_ids)))
        self.assertEqual(set(rule_ids), {result['ruleId'] for result in run['results']})
        for rule in driver['rules']:
            self.assertTrue(rule['shortDescription']['text'])
            self.assertIn(rule['defaultConfiguration']['level'], ('error', 'warning', 'note'))
            self.assertIn(rule['properties']['severity'], history.SEVERITY_RANKS)
            tags = rule['properties']['tags']
            self.assertEqual(len(tags), len(set(tags)))
        for result in run['results']:
            self.assertIn(result['level'], ('error', 'warning', 'note'))
            self.assertTrue(result['message']['text'].isprintable())
            self.assertLessEqual(len(result['message']['text']), sarif.MAX_TEXT)
            [location] = result['locations']
            uri = location['physicalLocation']['artifactLocation']['uri']
            self.assertRegex(uri, r'^network/(?:[A-Za-z0-9._~-]|%[0-9A-F]{2})+(?:/[0-9]+)?$')
            self.assertEqual(location['physicalLocation']['region'], {'startLine': 1})
            fingerprints = result['partialFingerprints']
            self.assertEqual(set(fingerprints), {'coldguardianFinding/v1', 'primaryLocationLineHash'})
            for value in fingerprints.values():
                self.assertRegex(value, r'^[0-9a-f]{32}$')
            self.assertLessEqual({'severity', 'finding_id', 'scan', 'category'}, set(result['properties']))
        properties = run['properties']
        self.assertEqual(properties['returned_results'], len(run['results']))
        self.assertEqual(properties['truncated'], properties['returned_results'] < properties['total_results'])

    def test_structure_rule_dedup_and_deterministic_order(self):
        findings = [
            device(9), device(8),
            {'category': 'risky_service', 'ip': HOST, 'port': 23, 'service': 'telnet', 'rule': 'telnet'},
            {'category': 'coverage', 'component': 'tcp_scan', 'ip': HOST},
            {'category': 'coverage', 'component': 'log_read'},
            {'category': 'service', 'ip': HOST, 'port': 23, 'service': 'telnet'},
            {'category': 'dns_entropy', 'count': 4},
        ]
        self.write_journal(_journal_row(STAMP_1, [_summary(), *findings]))
        first = self.export()
        self.assertEqual([r['id'] for r in first['tool']['driver']['rules']],
                         ['coverage/log_read', 'coverage/tcp_scan', 'new_device', 'risky_service/telnet'])
        self.assertEqual([r['ruleId'] for r in first['results']], [
            'risky_service/telnet', 'coverage/log_read', 'coverage/tcp_scan', 'new_device', 'new_device'])
        self.assertTrue(first['properties']['incomplete'])
        risky = first['results'][0]
        self.assertEqual(risky['level'], 'error')
        self.assertEqual(risky['locations'][0]['physicalLocation']['artifactLocation']['uri'], f'network/{HOST}/23')
        self.assertEqual(risky['properties'], {
            'severity': 'high', 'finding_id': f'{STAMP_1}:E4', 'scan': STAMP_1,
            'category': 'risky_service', 'service': 'telnet', 'port': 23})
        self.assertEqual(self.run_cli(), self.run_cli())

        self.write_journal(_journal_row(STAMP_2, [_summary(), *reversed(findings)]))
        second = self.export()

        def stable(run):
            return [(r['ruleId'], r['level'], r['message'], r['locations'], r['partialFingerprints'])
                    for r in run['results']]
        self.assertEqual(stable(first), stable(second))
        self.assertEqual(first['tool'], second['tool'])
        self.assertEqual(len({r['partialFingerprints']['primaryLocationLineHash'] for r in first['results']}), 5)

    def test_fingerprint_survives_severity_change_but_not_identity_change(self):
        def fingerprint(**fields):
            item = {'category': 'tls_expiry', 'ip': HOST, 'port': 443, 'server_name': 'a.example', **fields}
            [result] = sarif.build({'findings': [item]})['runs'][0]['results']
            return result['partialFingerprints']
        base = fingerprint(severity='warning', days_left=10)
        self.assertEqual(base, fingerprint(severity='expired', days_left=-1))
        self.assertNotEqual(base, fingerprint(port=8443))

    def test_severity_levels_and_minimum(self):
        expected = {'expired': 'error', 'critical': 'error', 'high': 'error', 'warning': 'warning',
                    'medium': 'warning', 'low': 'note', 'info': 'note'}
        self.assertEqual(set(sarif.SEVERITIES), set(expected))
        self.write_journal(_journal_row(STAMP_1, [
            _summary(), *(device(index, severity=name) for index, name in enumerate(expected, 1))]))
        run = self.export()
        self.assertEqual({r['properties']['severity']: r['level'] for r in run['results']}, expected)
        [rule] = run['tool']['driver']['rules']
        self.assertEqual(rule['defaultConfiguration']['level'], 'warning')
        for minimum in expected:
            with self.subTest(minimum=minimum):
                kept = {name for name in expected if history.SEVERITY_RANKS[name] >= history.SEVERITY_RANKS[minimum]}
                run = self.export('--min-severity', minimum)
                self.assertEqual({r['properties']['severity'] for r in run['results']}, kept)
                self.assertEqual(run['properties']['min_severity'], minimum)
        self.assert_fails('--min-severity', 'severe')

    def test_scan_selection(self):
        self.write_journal(
            _journal_row(STAMP_1, [_summary(), device(1)]),
            _journal_row(STAMP_2, [_summary(), device(2)]),
            _journal_row(STAMP_3, [_summary()]),
        )
        self.assertEqual(self.export()['results'], [])
        self.assertEqual(self.export()['properties']['scan'], STAMP_3)
        self.assertEqual(self.export('--scan', STAMP_1)['results'][0]['properties']['finding_id'], f'{STAMP_1}:E2')
        self.assertEqual(self.export('--scan', 'previous')['properties']['scan'], STAMP_2)
        for ref in ('20260101T000000.000000Z', '../alerts.jsonl', '', 'E1'):
            with self.subTest(ref=ref):
                self.assert_fails('--scan', ref)
                self.assert_fails('--diff', ref)
        (self.out / 'alerts.jsonl').unlink()
        (self.out / f'{STAMP_1}.json').write_text(json.dumps({'findings': [_summary(), device(7)]}))
        self.assertEqual(self.export()['properties']['scan'], STAMP_1)

    def test_diff_exports_only_added_findings(self):
        drift = {'category': 'new_ports', 'ip': HOST, 'ports': [22]}
        self.write_journal(
            _journal_row(STAMP_1, [_summary(), device(1), drift, device(5)], mode='quick'),
            _journal_row(STAMP_2, [_summary(), device(1), device(2), dict(drift, ports=[22, 23]), device(2)],
                         mode='deep'),
        )
        run = self.export('--diff', STAMP_1)
        self.assertEqual([r['properties']['finding_id'] for r in run['results']],
                         [f'{STAMP_2}:E3', f'{STAMP_2}:E5'])
        self.assertEqual({r['message']['text'] for r in run['results']}, {'New device at 192.168.247.2'})
        self.assertEqual(run['properties']['diff_base'], STAMP_1)
        self.assertTrue(run['properties']['coverage_warning'])
        self.assertIn('quick -> deep', run['properties']['coverage_warning_message'])
        added = history.diff_reports(history.read_config_file(self.config_path), STAMP_1, STAMP_2)['findings']['added']
        self.assertEqual(len(added), len(run['results']))
        self.assertEqual(self.export('--diff', 'previous'), run)
        self.assertEqual(self.export('--scan', STAMP_2, '--diff', STAMP_2)['results'], [])
        self.assertEqual(self.export('--diff', STAMP_1, '--min-severity', 'high')['results'], [])

    def test_demo_needs_no_state_and_excludes_saved_scan_options(self):
        with patch.object(cli.wizard, 'setup_config', return_value=self.root / 'missing.json'):
            run = self.export('--demo', '--format', 'sarif', config=False)
            self.assertEqual(self.run_cli('--demo', config=False), self.run_cli('--demo', config=False))
            code, text, error = self.run_cli(config=False)
        self.assertEqual((code, text), (2, ''))
        self.assertIn('Missing configuration', error)
        self.assertEqual([(r['ruleId'], r['properties']['finding_id']) for r in run['results']],
                         [('new_device', 'E2'), ('new_ports', 'E3')])
        self.assertEqual(run['properties']['scan'], 'demo')
        for args in (('--scan', STAMP_1), ('--diff', STAMP_1)):
            self.assertIn('--demo cannot be combined', self.assert_fails('--demo', *args))
        self.assert_fails('--format', 'csv')

    def test_output_is_atomic_and_refuses_unsafe_targets(self):
        target = self.root / 'result.sarif'
        self.assertEqual(self.run_cli('--demo', '--output', str(target)), (0, '', ''))
        expected = self.run_cli('--demo')[1]
        self.assertEqual(target.read_text(), expected)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        target.write_text('old')
        with contextlib.chdir(self.root):
            for name in ('result.sarif', './result.sarif', 'reports/result.sarif'):
                self.assertEqual(self.run_cli('--demo', '--output', name), (0, '', ''))
                self.assertEqual(Path(name).read_text(), expected)

        victim = self.root / 'victim'
        victim.write_text('keep')
        (self.root / 'link').symlink_to(victim)
        (self.root / 'dangling').symlink_to(self.root / 'absent')
        (self.root / 'linkdir').symlink_to(self.out)
        os.mkfifo(self.root / 'fifo')
        before = self.snapshot_tree()
        for name in ('link', 'dangling', 'fifo', 'reports', 'reports/', 'linkdir/x.sarif', 'missing/x.sarif',
                     'reports/../x.sarif', 'reports/..', 'victim/x.sarif', 'x' * 300, 'fifo/x.sarif'):
            with self.subTest(name=name[:30]):
                self.assert_fails('--demo', '--output', f'{self.root}/{name}')
                self.assertEqual(self.snapshot_tree(), before)
        for raw in ('', '.', '..', '/'):
            with self.subTest(raw=raw):
                self.assert_fails('--demo', '--output', raw)
        with patch('coldguardian.report.os.replace', side_effect=OSError('disk')):
            self.assert_fails('--demo', '--output', str(target))
        self.assert_fails('--output', str(self.root / 'never.sarif'))
        self.assertEqual(self.snapshot_tree(), before)

    def test_unsafe_or_corrupt_reports_fail_cleanly(self):
        self.assertIn('No archived scan reports', self.assert_fails())
        self.out.rmdir()
        self.assert_fails()
        self.assertTrue(self.tool()[0])
        self.assertFalse(self.out.exists())
        self.out.mkdir()

        journal, archived = self.out / 'alerts.jsonl', self.out / f'{STAMP_1}.json'
        good = json.dumps({'findings': [_summary(), device(1)]})
        for number in ('NaN', 'Infinity', '-Infinity', '1e999'):
            bad = json.dumps({'findings': [_summary(), dict(device(1), count='X')]}).replace('"X"', number)
            with self.subTest(number=number):
                archived.write_text(bad)
                self.assertIn('must be finite', self.assert_fails())
                self.assertTrue(self.tool()[0])
                (self.out / f'{STAMP_2}.json').write_text(good)
                self.assertIn('must be finite', self.assert_fails('--diff', STAMP_1))
                (self.out / f'{STAMP_2}.json').unlink()
        for data in (b'{not json', b'[]', b'{}', b'\xff', b'[' * 200000):
            for target in (archived, journal):
                with self.subTest(data=data[:10], target=target.suffix):
                    target.write_bytes(data + b'\n')
                    self.assert_fails()
                    self.assertTrue(self.tool()[0])
                    target.unlink()
                    archived.unlink(missing_ok=True)

        outside = self.root / 'outside.json'
        outside.write_text(good)
        for target in (archived, journal):
            with self.subTest(target=target.suffix):
                target.symlink_to(outside)
                self.assertIn('symlink', self.assert_fails())
                self.assertTrue(self.tool()[0])
                target.unlink()
                os.mkfifo(target)
                self.assertIn('regular file', self.assert_fails())
                self.assertTrue(self.tool()[0])
                target.unlink()
        archived.write_text(good)
        with patch.object(history._read_regular_file, '__kwdefaults__', {'max_bytes': 8}):
            self.assertIn('maximum supported size', self.assert_fails())

    def test_untrusted_text_is_sanitized(self):
        self.write_journal(_journal_row(STAMP_1, [
            _summary(),
            device(1, summary=f'token=hunter2 {HOME_PATH}', password='hunter2'),
            {'category': 'persistence_drift', 'path': HOME_PATH, 'change': 'added', 'sha256': 'a' * 64},
            {'category': 'tls_expiry', 'path': HOME_PATH, 'severity': 'critical', 'days_left': 3},
            {'category': 'kev_match', 'ip': HOST, 'port': 80, 'match': 'version', 'cve': 'CVE-2026-0001',
             'product': f'httpd {HOME_PATH}', 'version': '1.0'},
            {'category': 'new_device', 'ip': 'fe80::1%\x1b[31m‮\ud800' + 'z' * 500},
            {'category': 'new_ports', 'ip': HOST, 'ports': list(range(1, 2000))},
            {'category': 'invented', 'host': '../../etc'},
        ]))
        self.assertEqual(len(self.export()['results']), 7)
        failed, document = self.tool()
        self.assertFalse(failed)
        for text in (self.run_cli()[1], json.dumps(document)):
            for secret in ('hunter2', 'someone', '/home/', '\\u001b', '\\u202e', '\\ud800', str(self.root)):
                self.assertNotIn(secret, text)
        messages = [r['message']['text'] for r in document['runs'][0]['results']]
        self.assertTrue(any(m.endswith('...') for m in messages))
        self.assertTrue(any('httpd <redacted>' in m for m in messages))

    def test_coverage_messages_are_not_redacted(self):
        for component in COVERAGE_MESSAGES:
            with self.subTest(component=component):
                document = sarif.build({'findings': [{'category': 'coverage', 'component': component}]})
                self.assert_sarif(document)
                [rule] = document['runs'][0]['tool']['driver']['rules']
                self.assertEqual(rule['shortDescription']['text'], COVERAGE_MESSAGES[component])
                [result] = document['runs'][0]['results']
                self.assertEqual(result['message']['text'], COVERAGE_MESSAGES[component])

    def test_paths_with_spaces_are_redacted(self):
        products = ('httpd /test folder/private.pem', 'httpd /Users/Jane Doe/my app/secret key.pem', 'httpd (/var//x y')
        scope = 'fe80::1%C:\\Program Files\\My App\\cert.pem'
        self.write_journal(_journal_row(STAMP_1, [
            _summary(),
            *({'category': 'kev_match', 'ip': HOST, 'port': port, 'match': 'version', 'cve': 'CVE-2026-0001',
               'product': product, 'service': 'x-/srv/private'} for port, product in enumerate(products, 1)),
            {'category': 'kev_match', 'ip': HOST, 'port': 9, 'match': 'version', 'product': 'httpd /proc'},
            {'category': 'coverage', 'component': 'host_listeners'},
            {'category': 'new_device', 'ip': scope},
        ]))
        self.assertEqual(len(self.export()['results']), 6)
        failed, document = self.tool()
        self.assertFalse(failed)
        for text in (self.run_cli()[1], json.dumps(document)):
            for secret in ('test folder', 'private', 'Jane', 'Doe', 'my app', 'secret', 'x y', 'Program', 'cert'):
                self.assertNotIn(secret, text)
        messages = [r['message']['text'] for r in document['runs'][0]['results']]
        self.assertEqual(sum('httpd <redacted>' in m for m in messages), 2)
        self.assertIn('New device at fe80::1%<redacted>', messages)
        self.assertIn(COVERAGE_MESSAGES['host_listeners'], messages)
        self.assertTrue(any(f'httpd /proc on {HOST}:9' in m for m in messages))

    def test_path_redaction_boundaries(self):
        for path in ('/test folder/private.pem', '/Users/Jane Doe/my app/secret.pem', '//srv//a b', '/a b/c d/e f',
                     'C:\\Program Files\\My App\\cert.pem', 'c:/Program Files/cert.pem',
                     '\\\\server\\my share\\a.pem', '\\Users\\Jane Doe\\a.pem', '/\x00home/jane/a.pem'):
            for prefix in ('', 'httpd ', 'httpd (', 'fe80::1%', 'path='):
                with self.subTest(path=path, prefix=prefix):
                    self.assertEqual(sarif._clean(prefix + path), prefix + '<redacted>')
        for text in ('Check access to ss and /proc.', '/proc', '/proc/', 'Apache/2.4 mod_ssl/2.8', 'tcp/udp', '10.0.0.0/24'):
            with self.subTest(text=text):
                self.assertEqual(sarif._clean(text), text)

    def test_attached_paths_and_ordinary_slash_tokens(self):
        for prefix, path in (
                ('-I', '/home/demo/fixture-secret'),
                ('-L', '/usr/lib/fixture-secret'),
                ('-isystem', '/custom/include/fixture-secret'),
                ('-I', '/opt/my dir/fixture-secret'),
                ('_', '/home/demo/fixture-secret'),
                ('é', '/home/demo/fixture-secret'),
                ('x-i', '/home/demo/fixture-secret'),
                ('leading', r'\\server\share\fixture-secret'),
                ('-I', r'\Users\demo\fixture-secret'),
        ):
            for strict in (False, True):
                with self.subTest(prefix=prefix, path=path, strict=strict):
                    self.assertEqual(sarif._clean(prefix + path, strict_paths=strict), prefix + '<redacted>')
        for text in ('coverage/dns_parse', 'HTTP/1.1', 'text/plain', 'a/b'):
            self.assertEqual(sarif._clean(text), text)
            self.assertEqual(sarif._clean(text, strict_paths=True), text)

    def test_message_placeholders_and_links_are_escaped(self):
        scopes = {'test{0}': 'test{{0}}', '{foo}': '{{foo}}', '}{': '}}{{', '[x](1)': '[x] (1)',
                  '{' * 500: '{{' * (sarif.MAX_TEXT - 3 - len('New device at fe80::1%')) + '...'}
        for scope, expected in scopes.items():
            with self.subTest(scope=scope[:10]):
                self.write_journal(_journal_row(STAMP_1, [
                    _summary(), {'category': 'new_device', 'ip': f'fe80::1%{scope}'}]))
                [from_cli] = json.loads(self.run_cli()[1])['runs'][0]['results']
                [from_mcp] = self.tool()[1]['runs'][0]['results']
                self.assertEqual(from_cli, from_mcp)
                self.assertEqual(from_cli['message']['text'], f'New device at fe80::1%{expected}')
                self.assertNotRegex(from_cli['locations'][0]['physicalLocation']['artifactLocation']['uri'], r'[{}\[\]]')
        with patch.dict(sarif.DESCRIPTIONS, new_device='New {0} device'):
            [rule] = sarif.build({'findings': [device(1)]})['runs'][0]['tool']['driver']['rules']
        self.assertEqual(rule['shortDescription']['text'], 'New {{0}} device')

    def test_mcp_result_stays_under_the_response_limit(self):
        def finding(index, length):
            return {'category': 'risky_service', 'ip': f'fe80::{index:x}%' + '\U0001f600' * length,
                    'port': 1000 + index, 'rule': f'r{index:03d}', 'service': 's' * 32}

        for total, length, limit in ((50, 400, 50), (100, 400, 100), (100, 400, 1), (1, 50000, 50), (1, 50000, 1)):
            with self.subTest(total=total, length=length, limit=limit):
                self.write_journal(_journal_row(STAMP_1, [
                    _summary(), *(finding(index, length) for index in range(1, total + 1))]))
                failed, document = self.tool({'max_results': limit})
                self.assertFalse(failed)
                self.assert_sarif(document)
                [run] = document['runs']
                properties, returned = run['properties'], len(run['results'])
                self.assertEqual(properties['total_results'], total)
                self.assertEqual(properties['truncated'], returned < total)
                complete = json.loads(self.run_cli()[1])['runs'][0]['results']
                self.assertEqual(len(complete), total)
                self.assertEqual(run['results'], complete[:returned])
                if min(total, limit) == 1:
                    self.assertEqual(returned, 1)
                else:
                    self.assertTrue(1 < returned < limit)
                    size = len(mcp.encoded(mcp.tool_result(document, False)))
                    self.assertLessEqual(size, mcp.MAX_SARIF_BYTES)
                    self.assertGreater(size + size // returned * 2, mcp.MAX_SARIF_BYTES)

        with patch.object(mcp, 'MAX_SARIF_BYTES', 1):
            failed, document = self.tool({'demo': True}, path='')
        self.assertFalse(failed)
        self.assert_sarif(document)
        self.assertEqual(document['runs'][0]['results'], [])
        self.assertIs(document['runs'][0]['properties']['truncated'], True)

    def test_mcp_tool_validation_bounds_and_read_only(self):
        [schema] = [tool for tool in mcp.TOOLS if tool['name'] == 'guardian_sarif']
        self.assertEqual(set(schema['inputSchema']['properties']),
                         {'scan', 'diff_base', 'min_severity', 'demo', 'max_results'})
        self.assertIs(schema['inputSchema']['additionalProperties'], False)
        self.write_journal(
            _journal_row(STAMP_1, [_summary(), device(1)]),
            _journal_row(STAMP_2, [_summary(), device(1), *(
                {'category': 'kev_match', 'ip': '2001:db8:1111:2222:3333:4444:5555:6666', 'port': 10000 + index,
                 'match': 'version', 'product': 'p' * 64, 'version': '1' * 64, 'service': 's' * 32,
                 'cve': 'CVE-2026-0001'}
                for index in range(500)), *(
                {'category': 'risky_service', 'ip': HOST, 'port': 1000 + index, 'rule': f'{index:03d}' + 'r' * 60}
                for index in range(500))]),
        )
        before = self.snapshot_tree()
        for arguments, returned in (({}, 50), ({'max_results': 1}, 1),
                                    ({'max_results': mcp.MAX_SARIF_RESULTS}, mcp.MAX_SARIF_RESULTS)):
            with self.subTest(arguments=arguments):
                failed, document = self.tool(arguments)
                self.assertFalse(failed)
                self.assert_sarif(document)
                properties = document['runs'][0]['properties']
                self.assertEqual((properties['total_results'], properties['returned_results'],
                                  properties['truncated']), (1001, returned, True))
                self.assertEqual(document['runs'][0]['results'][0]['level'], 'error')
                self.assertNotIn(str(self.root), json.dumps(document))
        with patch.object(sarif, '_rule_id', lambda item: f"risky_service/{item.get('port', 0):05d}" + 'r' * 60):
            failed, _ = self.tool({'max_results': mcp.MAX_SARIF_RESULTS})
            self.assertFalse(failed)
        self.assertEqual(len(self.tool({'diff_base': STAMP_2, 'scan': STAMP_1})[1]['runs'][0]['results']), 0)
        self.assertEqual(self.tool({'scan': STAMP_1})[1], json.loads(self.run_cli('--scan', STAMP_1)[1]))
        failed, demo = self.tool({'demo': True}, path='')
        self.assertFalse(failed)
        self.assertEqual(demo, json.loads(self.run_cli('--demo')[1]))
        self.assertTrue(self.tool({}, path='')[0])
        failed, missing = self.tool({}, path=str(self.root / 'missing' / 'config.json'))
        self.assertTrue(failed)
        self.assertNotIn(str(self.root), json.dumps(missing))

        for arguments in (
            {'output': 'x.sarif'}, {'config': str(self.config_path)}, {'demo': 1}, {'demo': 'true'},
            {'scan': 1}, {'scan': ''}, {'scan': '../alerts.jsonl'}, {'diff_base': 'bad'}, {'diff_base': None},
            {'min_severity': 'severe'}, {'min_severity': ['high']}, {'max_results': 0},
            {'max_results': mcp.MAX_SARIF_RESULTS + 1}, {'max_results': True}, {'max_results': 1.0},
            {'demo': True, 'scan': STAMP_1}, {'demo': True, 'diff_base': 'previous'},
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.rpc(arguments)['error']['code'], -32602)
        self.assertEqual(self.snapshot_tree(), before)


if __name__ == '__main__':
    unittest.main()
