import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from coldguardian import cli, gate, history, mcp, notify, sarif
from coldguardian.report import safe_finding
from test_history_diff import STAMP_1, STAMP_2, _journal_row, _summary
from test_model import SCAN_HOST, scan_settings


def device(index, **fields):
    return {'category': 'new_device', 'ip': f'192.0.2.{index}', **fields}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.root / 'reports'
        self.out.mkdir()
        self.config = self.root / 'config.json'
        self.config.write_text(json.dumps(scan_settings(self.out, level='medium')))
        self.enterContext(patch('socket.socket', side_effect=AssertionError('unexpected socket')))
        self.enterContext(patch('subprocess.Popen', side_effect=AssertionError('unexpected subprocess')))
        self.enterContext(patch.object(cli, 'scan', side_effect=AssertionError('unexpected scan')))

    def journal(self, *rows):
        (self.out / 'alerts.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in rows))

    def cli(self, *args, config=True):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = cli.main(['gate', *args, *(['--config', str(self.config)] if config else [])])
            except SystemExit as exited:
                code = exited.code
        return code, stdout.getvalue(), stderr.getvalue()

    def verdict(self, code, *args, **kwargs):
        actual, stdout, error = self.cli('--json', *args, **kwargs)
        self.assertEqual((actual, error), (code, ''))
        data = json.loads(stdout)
        self.assertEqual(data['schema_version'], 1)
        self.assertEqual(data['command'], 'gate')
        self.assertEqual(data['exit_code'], code)
        self.assertEqual(data['status'], {0: 'pass', 1: 'fail', 2: 'failed'}[code])
        if code != 2:
            self.assertIs(data['passed'], code == 0)
        return data

    def rpc(self, arguments=None, *, method='tools/call', ident=1, framed=False, config=True):
        params = {'name': 'guardian_gate', 'arguments': arguments if arguments is not None else {}}
        request = {'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params}
        reader, writer = io.BytesIO(mcp.encoded(request, framed=framed)), io.BytesIO()
        self.assertEqual(mcp.serve(str(self.config) if config else '', reader, writer), 0)
        response = writer.getvalue()
        self.assertLessEqual(len(response), mcp.MAX_RESPONSE)
        if framed:
            header, response = response.split(b'\r\n\r\n', 1)
            self.assertEqual(header, f'Content-Length: {len(response)}'.encode())
        result = json.loads(response)
        self.assertEqual(result['id'], ident)
        return result

    def tool(self, args=None, *, error=False, **kwargs):
        response = self.rpc(args, **kwargs)['result']
        self.assertIs(response['isError'], error, response)
        self.assertEqual(json.loads(response['content'][0]['text']), response['structuredContent'])
        return response['structuredContent']

    def snapshot(self):
        return {p: (p.lstat().st_mode, p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob('*')}

    def write_approvals(self, *findings):
        fingerprint = history.read_config_file(self.config)['_fingerprint']
        (self.out / 'baseline.json').write_text(json.dumps({
            'fingerprint': fingerprint, 'hosts': {SCAN_HOST: [22]},
            'approvals': [
                {'finding_id': f'{STAMP_1}:E{index}', 'finding': safe_finding(item),
                 'reason': 'Reviewed fixture.', 'timestamp': '2026-01-01T00:00:00+00:00'}
                for index, item in enumerate(findings, 2)
            ],
        }))

    def test_thresholds_caps_and_schema(self):
        severities = ('info', 'low', 'medium', 'warning', 'high', 'critical', 'expired')
        self.journal(_journal_row(STAMP_1, [
            _summary(), {'category': 'service'}, *(device(i, severity=level) for i, level in enumerate(severities, 1)),
        ]))
        expected_order = ['expired', 'critical', 'high', 'medium', 'warning', 'low', 'info']
        for severity, count in zip(severities, (7, 6, 5, 5, 3, 2, 1)):
            with self.subTest(severity=severity):
                data = self.verdict(1, '--fail-on', severity, '--max-findings', str(count - 1))
                self.assertEqual([item['severity'] for item in data['violations']], expected_order[:count])
                self.assertEqual(data['summary'], {'evaluated_findings': 7, 'ignored_findings': 0,
                                                  'matching_findings': count, 'by_severity': dict.fromkeys(severities, 1)})
                self.assertEqual(data['total_violations'], count)
                self.assertIs(data['truncated'], False)
                self.assertEqual(self.verdict(0, '--fail-on', severity, '--max-findings', str(count))['violations'],
                                 data['violations'])
        data = self.verdict(1)
        self.assertEqual(set(data), {'schema_version', 'command', 'exit_code', 'passed', 'status', 'scan', 'diff_base',
                                    'demo', 'policy', 'summary', 'violations', 'total_violations', 'truncated'})
        self.assertEqual(data['scan'], STAMP_1)
        self.assertIsNone(data['diff_base'])
        self.assertIs(data['demo'], False)
        self.assertEqual(data['policy'], {'fail_on': 'high', 'max_findings': 0, 'ignore_rules': [],
                                         'ignore_approved': False})
        self.assertEqual(data['violations'][0]['finding_id'], f'{STAMP_1}:E9')
        self.assertEqual(self.tool(), data)
        self.assertTrue(self.cli()[1].startswith('FAIL '))
        self.assertTrue(self.cli('--max-findings', '3')[1].startswith('PASS '))

    def test_scan_diff_uses_added_multiset_and_original_finding_ids(self):
        prior, added = device(1, severity='high'), device(2, severity='high')
        self.journal(
            _journal_row(STAMP_1, [_summary(), prior, added, device(3, severity='high')]),
            _journal_row(STAMP_2, [_summary(), dict(prior, severity='expired'), added, added]),
        )
        self.assertEqual(self.verdict(1, '--scan', STAMP_1)['scan'], STAMP_1)
        data = self.verdict(1, '--diff', 'previous')
        self.assertEqual((data['scan'], data['diff_base']), (STAMP_2, STAMP_1))
        self.assertEqual(data['summary']['evaluated_findings'], 1)
        self.assertEqual(data['violations'][0]['ip'], added['ip'])
        self.assertIn(data['violations'][0]['finding_id'], (f'{STAMP_2}:E3', f'{STAMP_2}:E4'))
        self.assertEqual(self.tool({'scan': STAMP_2, 'diff_base': STAMP_1}), data)
        self.assertEqual(self.verdict(0, '--diff', STAMP_2)['total_violations'], 0)

    def test_ignored_rules_and_human_approvals(self):
        approved = device(1, severity='high')
        risky = {'category': 'risky_service', 'ip': '192.0.2.8', 'port': 8080, 'rule': 'fixture-rule'}
        self.journal(_journal_row(STAMP_2, [_summary(), approved, device(2, severity='high'), risky,
                                          {'category': 'coverage', 'component': 'dns_parse'}]))
        baseline = self.out / 'baseline.json'
        fingerprint = history.read_config_file(self.config)['_fingerprint']
        entry = {'finding_id': f'{STAMP_1}:E2', 'finding': safe_finding(approved),
                 'reason': 'The fixture device was reviewed.', 'timestamp': '2026-01-01T00:00:00+00:00'}
        invalid = dict(entry, finding=safe_finding(device(2)), reason=' ')
        baseline.write_text(json.dumps({'fingerprint': fingerprint, 'hosts': {SCAN_HOST: [22]},
                                       'approvals': [entry, invalid]}))
        for rule in ('fixture-rule', 'risky_service', 'risky_service/fixture-rule'):
            with self.subTest(rule=rule):
                args = ['--fail-on', 'warning', '--ignore-rule', rule, '--ignore-rule', 'coverage/dns_parse',
                        '--ignore-rule', rule, '--max-findings', '1']
                self.assertEqual(self.verdict(1, *args)['summary']['ignored_findings'], 2)
                data = self.verdict(0, *args, '--ignore-approved')
                self.assertEqual(data['summary']['ignored_findings'], 3)
                self.assertEqual(data['policy']['ignore_rules'], ['coverage/dns_parse', rule])
                self.assertEqual([item['ip'] for item in data['violations']], [device(2)['ip']])
                self.assertEqual(self.tool(data['policy']), data)
        saved = json.loads(baseline.read_text())
        baseline.write_text(json.dumps(dict(saved, fingerprint='stale')))
        self.assertEqual(self.verdict(1, '--ignore-approved')['summary']['ignored_findings'], 0)

    def test_hard_page_approval_cannot_suppress_a_saved_finding_without_tiers(self):
        hard = {'category': 'new_ports', 'ip': '192.0.2.1', 'ports': [8080], 'delivery_class': 'hard_page'}
        self.assertNotIn('tiers', history.read_config_file(self.config))
        self.journal(_journal_row(STAMP_2, [_summary(), hard]))
        self.write_approvals(hard)
        self.assertTrue(notify.notification_items([hard], approvals=[safe_finding(hard)]))
        result = self.verdict(1, '--ignore-approved')
        self.assertEqual(result['summary']['ignored_findings'], 0)
        self.assertEqual(result['total_violations'], 1)
        self.assertEqual(result, gate.evaluate(self.config, ignore_approved=True))
        self.assertEqual(result, self.tool({'ignore_approved': True}))

    def test_approved_device_with_risky_service_survives_diff_and_rule_exclusion(self):
        new_device = device(4)
        risky = {'category': 'risky_service', 'ip': new_device['ip'], 'port': 8080}
        self.journal(_journal_row(STAMP_1, [_summary(), risky]),
                     _journal_row(STAMP_2, [_summary(), risky, new_device]))
        for approve_service, cli_args, options, ignored, categories in (
                (False, (), {}, 0, ['risky_service', 'new_device']),
                (True, (), {}, 1, ['new_device']),
                (False, ('--diff', 'previous'), {'diff_base': 'previous'}, 0, ['new_device']),
                (False, ('--ignore-rule', 'risky_service'), {'ignore_rules': ['risky_service']}, 1, ['new_device']),
        ):
            with self.subTest(cli_args=cli_args, approve_service=approve_service):
                approvals = [new_device, risky] if approve_service else [new_device]
                self.write_approvals(*approvals)
                notified = notify.notification_items([risky, new_device], approvals=list(map(safe_finding, approvals)))
                self.assertIn(f"new_device:{new_device['ip']}", notified)
                result = self.verdict(1, '--ignore-approved', '--fail-on', 'medium', *cli_args)
                self.assertEqual(result['summary']['ignored_findings'], ignored)
                self.assertEqual([item['category'] for item in result['violations']], categories)
                args = {'ignore_approved': True, 'fail_on': 'medium', **options}
                self.assertEqual(result, gate.evaluate(self.config, **args))
                self.assertEqual(result, self.tool(args))

    def test_demo_and_invalid_cli_arguments(self):
        before = self.snapshot()
        with patch.object(cli.wizard, 'setup_config', side_effect=AssertionError('unexpected configuration lookup')):
            self.assertEqual(self.verdict(0, '--demo', config=False)['summary']['evaluated_findings'], 2)
            data = self.verdict(1, '--demo', '--fail-on', 'medium', '--ignore-approved', config=False)
        self.assertIs(data['demo'], True)
        self.assertIsNone(data['scan'])
        self.assertEqual([item['finding_id'] for item in data['violations']], ['E2', 'E3'])
        self.assertEqual(self.tool({'demo': True, **data['policy']}, config=False), data)
        self.assertEqual(self.cli('--demo', '--json'), self.cli('--demo', '--json'))
        for arguments in (('--demo', '--scan', STAMP_1), ('--demo', '--diff', STAMP_1),
                          ('--fail-on', 'severe'), ('--max-findings', '-1'), ('--max-findings', '1.5'),
                          ('--ignore-rule', ''), ('--ignore-rule', 'new\x00ports'), ('--scan', '../baseline.json')):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.cli(*arguments)[0], 2)
        self.assertEqual(self.snapshot(), before)

    def test_unsafe_and_corrupt_saved_inputs(self):
        self.assertIn('No archived scan', self.verdict(2)['message'])
        archive, journal = self.out / f'{STAMP_1}.json', self.out / 'alerts.jsonl'
        good = self.root / 'outside.json'
        good.write_text(json.dumps(_journal_row(STAMP_1, [_summary(), device(1)])))
        for target in (archive, journal):
            for content in ('{broken\n', '{"findings": null}\n', good.read_text().replace(
                    '"category": "new_device"', '"category": "new_device", "count": NaN') + '\n'):
                with self.subTest(target=target.name, content=content[:50]):
                    target.write_text(content)
                    self.verdict(2)
                    self.tool(error=True)
            target.unlink()
            for create, message in ((lambda: target.symlink_to(good), 'symlink'),
                                    (lambda: os.mkfifo(target), 'regular file')):
                create()
                self.assertIn(message, self.verdict(2)['message'])
                self.assertIn(message, self.tool(error=True)['message'])
                target.unlink()
        archive.write_text(good.read_text())
        base = self.out / f'{STAMP_2}.json'
        base.write_text(good.read_text().replace('"category": "new_device"',
                                                '"category": "new_device", "count": 1e999'))
        self.assertIn('finite', self.verdict(2, '--scan', STAMP_1, '--diff', STAMP_2)['message'])
        base.unlink()
        baseline = self.out / 'baseline.json'
        baseline.symlink_to(good)
        self.verdict(0)
        self.assertIn('symlink', self.verdict(2, '--ignore-approved')['message'])
        baseline.unlink()
        os.mkfifo(baseline)
        self.assertIn('regular file', self.tool({'ignore_approved': True}, error=True)['message'])
        baseline.unlink()
        baseline.write_text('{"fingerprint": NaN}')
        self.assertIn('Corrupt approval store', self.verdict(2, '--ignore-approved')['message'])
        original = self.out.rename(self.root / 'actual')
        self.out.symlink_to(original, target_is_directory=True)
        self.assertIn('symlink', self.verdict(2)['message'])
        self.assertNotIn(str(self.root), json.dumps(self.tool(error=True)))

    def test_redaction_and_read_only(self):
        paths = ('/var/tmp/fixture-secret', '/fixture-secret', r'C:\Program Files\fixture-secret',
                 r'\\server\share\fixture-secret', r'\Users\fixture-secret',
                 '~/fixture-secret', '~user/fixture-secret', 'file:///tmp/fixture-secret',
                 'FILE:%2Ffixture-secret')
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(sarif._clean('target ' + path, strict_paths=True), 'target <redacted>')
        self.journal(_journal_row(STAMP_1, [
            _summary(),
            *({'category': 'risky_service', 'severity': 'high', 'ip': f'fe80::{index + 1}%{path}',
               'service': 'x-/fixture-secret', 'summary': path}
              for index, path in enumerate(paths)),
            {'category': 'persistence_drift', 'path': paths[0], 'change': 'changed'},
            {'category': 'kev_match', 'product': 'Server /var/tmp/fixture-secret', 'match': 'version'},
        ]))
        before = self.snapshot()
        data = self.verdict(1, '--ignore-approved')
        self.assertEqual(data, self.tool({'ignore_approved': True}))
        self.assertEqual(data['total_violations'], len(paths) + 2)
        output = json.dumps(data)
        self.assertIn('<redacted>', output)
        for secret in ('fixture-secret', 'Program Files', str(self.root)):
            self.assertNotIn(secret, output)
        self.assertEqual(self.snapshot(), before)

    def test_attached_paths_in_gate_output(self):
        self.journal(_journal_row(STAMP_1, [
            _summary(),
            {'category': 'kev_match', 'match': 'version', 'product': 'gcc -I/home/demo/fixture-secret',
             'service': 'x-i/home/demo/fixture-secret'},
            {'category': 'kev_match', 'match': 'version', 'product': 'gcc -I/opt/my dir/fixture-secret'},
            {'category': 'new_device', 'severity': 'high', 'ip': r'fe80::1%-I\\fileserver\share\fixture-secret'},
            {'category': 'new_device', 'severity': 'high', 'ip': r'fe80::2%-I\Users\demo\fixture-secret'},
            {'category': 'coverage', 'component': 'dns_parse'},
        ]))
        result = self.verdict(1, '--fail-on', 'warning')
        self.assertEqual(result, self.tool({'fail_on': 'warning'}))
        self.assertEqual(result['total_violations'], 5)
        self.assertIn('coverage/dns_parse', [item['rule_id'] for item in result['violations']])
        code, text, error = self.cli('--fail-on', 'warning')
        self.assertEqual((code, error), (1, ''))
        self.assertIn('5 findings', text)
        for output in (text, json.dumps(result)):
            for fragment in ('fixture-secret', '/home/demo', '/opt/my dir', 'fileserver', 'Users'):
                self.assertNotIn(fragment, output)
        self.assertTrue(all('<redacted>' in item['summary'] for item in result['violations']
                            if item['category'] != 'coverage'))

    def test_mcp_schema_and_invalid_params(self):
        tools = self.rpc(method='tools/list')['result']['tools']
        [tool] = [tool for tool in tools if tool['name'] == 'guardian_gate']
        self.assertTrue(tool['annotations']['readOnlyHint'])
        schema = tool['inputSchema']
        self.assertIs(schema['additionalProperties'], False)
        self.assertEqual(set(schema['properties']), {'demo', 'scan', 'diff_base', 'fail_on', 'max_findings',
                                                    'ignore_rules', 'ignore_approved', 'max_violations'})
        self.assertEqual(schema['properties']['max_violations'],
                         {'type': 'integer', 'default': 50, 'minimum': 1, 'maximum': 100})
        for arguments in (
            [], {'output': 'gate.json'}, {'/some/secret/path': 0}, {'config': str(self.config)},
            {'demo': 1}, {'ignore_approved': 'true'}, {'ignore_approved': None}, {'scan': 1}, {'scan': ''},
            {'scan': '20261301T000000.000000Z'}, {'scan': '../outside.json'}, {'diff_base': 'latest\x00'},
            {'demo': True, 'scan': STAMP_1}, {'demo': True, 'diff_base': 'previous'}, {'fail_on': []},
            {'fail_on': ''}, {'fail_on': 'high\x00'}, {'fail_on': 'severe'}, {'max_findings': -1},
            {'max_findings': True}, {'max_findings': 1.0}, {'ignore_rules': 'new_ports'}, {'ignore_rules': [1]},
            {'ignore_rules': ['']}, {'ignore_rules': ['new\x00ports']}, {'max_violations': 0},
            {'max_violations': 101}, {'max_violations': True}, {'max_violations': '2'},
        ):
            with self.subTest(arguments=arguments):
                response = self.rpc(arguments)
                self.assertEqual(response['error']['code'], -32602)
                self.assertNotIn('/some/secret/path', json.dumps(response))

    def test_mcp_full_response_budget_preserves_verdict_and_counts(self):
        def risky(index):
            return {'category': 'risky_service', 'ip': f'fe80::{index:x}%' + '😀' * 400,
                    'port': 1000 + index, 'rule': f'r{index:03d}'}

        self.journal(_journal_row(STAMP_1, [_summary(), *(risky(i) for i in range(1, 101))]))
        before = self.snapshot()
        cli_data = self.verdict(1)
        self.assertEqual(len(cli_data['violations']), 50)
        self.assertEqual(cli_data['total_violations'], 100)
        args = {'max_violations': 100}
        for framed in (False, True):
            data = self.tool(args, ident='🍎' * 128, framed=framed)
            returned = len(data['violations'])
            self.assertTrue(1 < returned < 50)
            self.assertTrue(data['truncated'])
            self.assertEqual(data, dict(cli_data, violations=cli_data['violations'][:returned]))
        one = self.tool({'max_violations': 1, 'max_findings': 100})
        self.assertIs(one['passed'], True)
        self.assertEqual(len(one['violations']), 1)
        self.assertTrue(one['truncated'])
        self.assertEqual(one['summary'], cli_data['summary'])
        self.assertEqual(self.snapshot(), before)
