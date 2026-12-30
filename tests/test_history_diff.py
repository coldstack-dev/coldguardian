import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from coldguardian import cli, history, mcp, report, scan
from test_model import SCAN_HOST, scan_settings


STAMP_1 = '20261120T100000.000000Z'
STAMP_2 = '20261120T110000.000000Z'
STAMP_3 = '20261120T120000.000000Z'


def _summary(host_count=2, *, network_complete=True, log_complete=True):
    return {
        'category': 'scan_summary',
        'host_count': host_count,
        'network_complete': network_complete,
        'log_sources': 0,
        'log_coverage_complete': log_complete,
    }


def _journal_row(stamp, findings, *, mode=None, hosts=None):
    row = {
        'timestamp': stamp,
        'scanner_peak_rss_kib': 4096,
        'findings': findings,
        'model_explanations': {},
        'evidence': [report.evidence_fields(f, i) for i, f in enumerate(findings)],
    }
    if mode is not None:
        row['mode'] = mode
    if hosts is not None:
        row['hosts'] = hosts
    return row


class HistoryDiffTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.root / 'reports'
        self.out.mkdir(mode=0o700)
        self.config_path = self.root / 'config.json'
        self.settings = scan_settings(self.out, level='medium')
        self.config_path.write_text(json.dumps(self.settings))
        self.enterContext(patch('socket.socket', side_effect=AssertionError('unexpected socket')))
        self.enterContext(patch('subprocess.Popen', side_effect=AssertionError('unexpected subprocess')))
        self.enterContext(patch.object(scan, 'scan', side_effect=AssertionError('unexpected scan')))

    def write_journal(self, rows):
        data = ''.join(json.dumps(row, sort_keys=True) + '\n' for row in rows)
        (self.out / 'alerts.jsonl').write_text(data)

    def run_cli(self, *args, expect_json=True):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main([*args, '--config', str(self.config_path), *(['--json'] if expect_json else [])])
        payload = json.loads(stdout.getvalue()) if expect_json else stdout.getvalue()
        return code, payload, stderr.getvalue()

    def rpc(self, *messages, path=None):
        lines = b''.join(json.dumps(m).encode() + b'\n' for m in messages)
        output = io.BytesIO()
        self.assertEqual(mcp.serve(str(self.config_path) if path is None else path, io.BytesIO(lines), output), 0)
        return [json.loads(line) for line in output.getvalue().decode().splitlines()]

    def mcp_call(self, name, arguments=None, *, path=None):
        [response] = self.rpc(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
             'params': {'name': name, **({} if arguments is None else {'arguments': arguments})}},
            path=path,
        )
        return response

    def mcp_tool(self, name, arguments=None, *, path=None):
        result = self.mcp_call(name, arguments, path=path)['result']
        self.assertEqual(json.loads(result['content'][0]['text']), result['structuredContent'])
        return result['isError'], result['structuredContent']

    def snapshot_tree(self):
        return {
            p: (p.read_bytes(), os.stat(p).st_mtime_ns, os.stat(p).st_mode)
            for p in sorted(self.root.rglob('*'))
            if p.is_file() and not p.is_symlink()
        }

    def test_empty_single_and_multi_report_history_and_limit(self):
        missing_dir = self.root / 'does-not-exist'
        self.settings['output_dir'] = str(missing_dir)
        self.config_path.write_text(json.dumps(self.settings))
        code, empty_missing, _ = self.run_cli('history')
        self.assertEqual(code, 0)
        self.assertFalse(missing_dir.exists())
        self.assertEqual(empty_missing['schema_version'], 1)
        self.assertEqual(empty_missing['reports'], [])
        self.assertEqual(empty_missing['total'], 0)
        self.assertIsNone(empty_missing['latest_report_id'])

        self.settings['output_dir'] = str(self.out)
        self.config_path.write_text(json.dumps(self.settings))
        code, text, _ = self.run_cli('history', expect_json=False)
        self.assertEqual(code, 0)
        self.assertEqual(text.strip(), 'No archived scan reports found.')

        self.write_journal([
            _journal_row(STAMP_1, [_summary(2)], mode='quick', hosts={SCAN_HOST: [22], '192.168.247.3': [80]}),
        ])
        code, single, _ = self.run_cli('history')
        self.assertEqual(code, 0)
        self.assertEqual(single['total'], 1)
        self.assertEqual(single['latest_report_id'], STAMP_1)
        self.assertEqual(single['reports'], [{
            'report_id': STAMP_1,
            'timestamp': '2026-11-20T10:00:00.000000Z',
            'mode': 'quick',
            'status': 'clean',
            'incomplete': False,
            'coverage': 'complete',
            'findings_count': 0,
            'hosts_count': 2,
            'services_count': 2,
            'is_latest': True,
        }])

        # Multi-report with intervening management record (excluded) and legacy row (no mode/hosts)
        self.write_journal([
            _journal_row(STAMP_1, [_summary(2)]),
            _journal_row('20261120T103000.000000Z', [{'category': 'baseline_approved'}]),
            _journal_row(STAMP_2, [
                _summary(2, network_complete=False),
                {'category': 'coverage', 'component': 'host_offline', 'ip': '192.168.247.3'},
            ], mode='quick', hosts={SCAN_HOST: []}),
            _journal_row(STAMP_3, [
                _summary(3),
                {'category': 'new_device', 'ip': '192.168.247.9'},
                {'category': 'service', 'ip': '192.168.247.9', 'port': 22, 'service': 'ssh'},
                {'category': 'service', 'ip': '192.168.247.9', 'port': 8080, 'service': 'http'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.3': [80], '192.168.247.9': [22, 8080]}),
        ])
        code, limited, _ = self.run_cli('history', '--limit', '2')
        self.assertEqual(code, 0)
        self.assertEqual(limited['total'], 3)
        self.assertTrue(limited['truncated'])
        self.assertEqual([r['report_id'] for r in limited['reports']], [STAMP_3, STAMP_2])
        self.assertTrue(limited['reports'][0]['is_latest'])
        self.assertFalse(limited['reports'][1]['is_latest'])
        self.assertEqual(limited['reports'][0]['findings_count'], 1)
        self.assertEqual(limited['reports'][0]['hosts_count'], 3)
        self.assertEqual(limited['reports'][0]['services_count'], 4)
        self.assertEqual(limited['reports'][1]['services_count'], 0)
        self.assertTrue(limited['reports'][1]['incomplete'])
        self.assertEqual(limited['reports'][1]['coverage'], 'incomplete')

        code, full, _ = self.run_cli('history', '--limit', '10')
        self.assertEqual(code, 0)
        self.assertFalse(full['truncated'])
        self.assertEqual([r['report_id'] for r in full['reports']], [STAMP_3, STAMP_2, STAMP_1])
        self.assertIsNone(full['reports'][2]['mode'])
        self.assertEqual(full['reports'][2]['hosts_count'], 2)

        code, table, _ = self.run_cli('history', expect_json=False)
        self.assertEqual(code, 0)
        self.assertIn('REPORT_ID', table)
        self.assertIn(STAMP_3, table)
        self.assertIn('*', table)

    def test_history_rejects_invalid_limit_and_bad_config(self):
        for bad_limit in ('0', '-5'):
            code, payload, err = self.run_cli('history', '--limit', bad_limit)
            self.assertEqual(code, 2)
            self.assertEqual(payload['status'], 'failed')
            self.assertEqual(payload['exit_code'], 2)
            self.assertIn('positive integer', err)

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exited:
                cli.main(['history', '--limit', 'not-an-int', '--config', str(self.config_path)])
            self.assertEqual(exited.exception.code, 2)

        for bad_cfg in ('not json', '[]', json.dumps({'lan_cidr': '1.2.3.0/24'})):
            self.config_path.write_text(bad_cfg)
            code, payload, _ = self.run_cli('history')
            self.assertEqual(code, 2)
            self.assertEqual(payload['status'], 'failed')

    def test_diff_default_explicit_findings_inventory_and_exit_codes(self):
        # Fewer than 2 reports fails default diff with exit 2
        self.write_journal([_journal_row(STAMP_1, [_summary(1)], mode='deep', hosts={SCAN_HOST: [22]})])
        code, missing, _ = self.run_cli('diff')
        self.assertEqual(code, 2)
        self.assertEqual(missing['status'], 'failed')

        self.write_journal([
            _journal_row(STAMP_1, [
                _summary(3),
                {'category': 'new_ports', 'ip': '192.168.247.3', 'ports': [80]},
                {'category': 'tls_expiry', 'path': '/etc/ssl/site.pem', 'severity': 'warning',
                 'days_left': 10, 'not_after': '2026-11-30T00:00:00Z'},
                {'category': 'kev_match', 'ip': '192.168.247.3', 'port': 80, 'product': 'nginx',
                 'cve': 'CVE-2026-0001', 'match': 'product'},
                {'category': 'new_device', 'ip': '192.168.247.5'},
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh', 'product': 'OpenSSH'},
                {'category': 'service', 'ip': '192.168.247.5', 'port': 80, 'service': 'http'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.3': [80], '192.168.247.5': [80]}),
            _journal_row(STAMP_2, [
                _summary(3),
                {'category': 'new_ports', 'ip': '192.168.247.3', 'ports': [80, 8080]},
                {'category': 'tls_expiry', 'path': '/etc/ssl/site.pem', 'severity': 'critical',
                 'days_left': 2, 'not_after': '2026-11-30T00:00:00Z'},
                {'category': 'kev_match', 'ip': '192.168.247.3', 'port': 80, 'product': 'nginx',
                 'version': '1.24', 'cve': 'CVE-2026-0001', 'match': 'version'},
                {'category': 'risky_service', 'ip': '192.168.247.9', 'port': 23, 'rule': 'telnet',
                 'service': 'telnet', 'title': 'Telnet exposed', 'reason': 'Cleartext login'},
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh', 'product': 'OpenSSH'},
                {'category': 'service', 'ip': '192.168.247.9', 'port': 23, 'service': 'telnet'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.3': [80, 8080], '192.168.247.9': [23]}),
            _journal_row(STAMP_3, [
                _summary(2),
                {'category': 'tls_expiry', 'path': '/etc/ssl/site.pem', 'severity': 'warning',
                 'days_left': 12, 'not_after': '2026-12-02T00:00:00Z'},
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh', 'product': 'OpenSSH'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.3': [80]}),
        ])

        # Default diff: STAMP_2 (previous) -> STAMP_3 (latest): only removals and de-escalation => exit 0
        code, resolved, _ = self.run_cli('diff')
        self.assertEqual(code, 0)
        self.assertEqual(resolved['status'], 'clean')
        self.assertEqual(resolved['from_report']['report_id'], STAMP_2)
        self.assertEqual(resolved['to_report']['report_id'], STAMP_3)
        self.assertFalse(resolved['coverage_warning'])
        self.assertIsNone(resolved['coverage_warning_message'])
        self.assertEqual(resolved['findings']['added'], [])
        self.assertEqual({f['category'] for f in resolved['findings']['removed']},
                         {'new_ports', 'kev_match', 'risky_service'})
        self.assertEqual(len(resolved['findings']['changed']), 1)
        self.assertFalse(resolved['findings']['changed'][0]['escalated'])
        self.assertEqual(resolved['findings']['changed'][0]['changes']['severity'], {'from': 'critical', 'to': 'warning'})
        self.assertEqual(resolved['inventory']['hosts_removed'], ['192.168.247.9'])
        self.assertEqual(resolved['inventory']['hosts_added'], [])
        self.assertEqual([(s['host'], s['port'], s.get('service')) for s in resolved['inventory']['services_removed']],
                         [('192.168.247.3', 8080, None), ('192.168.247.9', 23, 'telnet')])

        # Explicit 2-arg diff: STAMP_1 -> STAMP_2: added risky_service + escalated tls_expiry, new_ports, kev_match => exit 1
        code, escalated, _ = self.run_cli('diff', STAMP_1, STAMP_2)
        self.assertEqual(code, 1)
        self.assertEqual(escalated['status'], 'bad')
        self.assertEqual([f['category'] for f in escalated['findings']['added']], ['risky_service'])
        self.assertEqual([f['category'] for f in escalated['findings']['removed']], ['new_device'])
        changed_by_cat = {c['identity']['category']: c for c in escalated['findings']['changed']}
        self.assertEqual(set(changed_by_cat), {'new_ports', 'tls_expiry', 'kev_match'})
        self.assertTrue(changed_by_cat['new_ports']['escalated'])
        self.assertEqual(changed_by_cat['new_ports']['changes']['ports'], {'from': [80], 'to': [80, 8080]})
        self.assertTrue(changed_by_cat['tls_expiry']['escalated'])
        self.assertEqual(changed_by_cat['tls_expiry']['changes']['severity'], {'from': 'warning', 'to': 'critical'})
        self.assertTrue(changed_by_cat['kev_match']['escalated'])
        self.assertEqual(changed_by_cat['kev_match']['changes']['match'], {'from': 'product', 'to': 'version'})
        self.assertEqual(escalated['inventory']['hosts_added'], ['192.168.247.9'])
        self.assertEqual(escalated['inventory']['hosts_removed'], ['192.168.247.5'])
        self.assertEqual([(s['host'], s['port']) for s in escalated['inventory']['services_added']],
                         [('192.168.247.3', 8080), ('192.168.247.9', 23)])
        self.assertEqual([(s['host'], s['port']) for s in escalated['inventory']['services_removed']], [('192.168.247.5', 80)])

        # 1-arg diff: STAMP_1 -> latest (STAMP_3)
        code, one_arg, _ = self.run_cli('diff', STAMP_1)
        self.assertEqual(code, 0)
        self.assertEqual((one_arg['from_report']['report_id'], one_arg['to_report']['report_id']), (STAMP_1, STAMP_3))

        # Human output renders cleanly
        code, text, _ = self.run_cli('diff', STAMP_1, STAMP_2, expect_json=False)
        self.assertEqual(code, 1)
        self.assertIn(f'Diff: {STAMP_1} -> {STAMP_2}', text)
        self.assertIn('Findings:', text)
        self.assertIn('Inventory:', text)
        self.assertIn('(escalated)', text)

        # Unknown report ID -> exit 2
        code, unknown, _ = self.run_cli('diff', '20260101T000000.000000Z', 'latest')
        self.assertEqual(code, 2)
        self.assertEqual(unknown['status'], 'failed')

    def test_incomplete_scan_sets_coverage_warning(self):
        self.write_journal([
            _journal_row(STAMP_1, [
                _summary(2, network_complete=True),
                {'category': 'new_device', 'ip': '192.168.247.8'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.8': [80]}),
            _journal_row(STAMP_2, [
                _summary(1, network_complete=False),
                {'category': 'coverage', 'component': 'lan_discovery', 'error_type': 'TimeoutExpired'},
            ], mode='deep', hosts={SCAN_HOST: [22]}),
        ])
        code, to_incomplete, _ = self.run_cli('diff', STAMP_1, STAMP_2)
        self.assertEqual(code, 0)
        self.assertTrue(to_incomplete['coverage_warning'])
        self.assertIn('TO scan was incomplete', to_incomplete['coverage_warning_message'])
        self.assertEqual([f['category'] for f in to_incomplete['findings']['removed']], ['new_device'])
        self.assertEqual([f['component'] for f in to_incomplete['findings']['added']], ['lan_discovery'])
        self.assertEqual(to_incomplete['inventory']['hosts_removed'], ['192.168.247.8'])

        code, from_incomplete, _ = self.run_cli('diff', STAMP_2, STAMP_1)
        self.assertEqual(code, 1)
        self.assertTrue(from_incomplete['coverage_warning'])
        self.assertIn('FROM scan was incomplete', from_incomplete['coverage_warning_message'])

        code, both_incomplete, _ = self.run_cli('diff', STAMP_2, STAMP_2)
        self.assertEqual(code, 0)
        self.assertTrue(both_incomplete['coverage_warning'])
        self.assertIn('Both FROM and TO scans were incomplete', both_incomplete['coverage_warning_message'])

        code, text, _ = self.run_cli('diff', STAMP_1, STAMP_2, expect_json=False)
        self.assertEqual(code, 0)
        self.assertIn('Warning:', text)

    def test_path_traversal_symlink_and_fifo_refusal(self):
        self.write_journal([
            _journal_row(STAMP_1, [_summary(1)], hosts={SCAN_HOST: [22]}),
            _journal_row(STAMP_2, [_summary(1)], hosts={SCAN_HOST: [22]}),
        ])
        bad_refs = [
            '../baseline.json',
            '../../etc/passwd',
            'latest/../../etc/passwd',
            STAMP_1 + '/foo',
            STAMP_1 + '\x00.json',
            '20269999T999999.000000Z',
            'alerts.jsonl',
            'state.json',
        ]
        for ref in bad_refs:
            with self.subTest(ref=ref):
                code, payload, _ = self.run_cli('diff', ref, 'latest')
                self.assertEqual(code, 2)
                self.assertEqual(payload['status'], 'failed')
                resp = self.mcp_call('diff_reports', {'from_report': ref})
                self.assertEqual(resp['error']['code'], -32602)

        # Symlinked alerts.jsonl
        real_journal = self.root / 'real-alerts.jsonl'
        real_journal.write_text((self.out / 'alerts.jsonl').read_text())
        (self.out / 'alerts.jsonl').unlink()
        (self.out / 'alerts.jsonl').symlink_to(real_journal)
        self.assertEqual(self.run_cli('history')[0], 2)
        self.assertEqual(self.run_cli('diff')[0], 2)
        self.assertTrue(self.mcp_tool('list_reports')[0])
        self.assertTrue(self.mcp_tool('diff_reports')[0])

        # Symlinked standalone <stamp>.json
        (self.out / 'alerts.jsonl').unlink()
        real_report = self.root / 'real-report.json'
        real_report.write_text(json.dumps({'findings': [_summary(1)]}))
        (self.out / f'{STAMP_3}.json').symlink_to(real_report)
        self.assertEqual(self.run_cli('history')[0], 2)
        self.assertTrue(self.mcp_tool('list_reports')[0])
        (self.out / f'{STAMP_3}.json').unlink()

        # Symlinked output_dir
        link_out = self.root / 'link-reports'
        link_out.symlink_to(self.out)
        self.settings['output_dir'] = str(link_out)
        self.config_path.write_text(json.dumps(self.settings))
        self.assertEqual(self.run_cli('history')[0], 2)
        self.assertTrue(self.mcp_tool('list_reports')[0])

        # Symlinked config file
        self.settings['output_dir'] = str(self.out)
        self.config_path.write_text(json.dumps(self.settings))
        link_cfg = self.root / 'link-config.json'
        link_cfg.symlink_to(self.config_path)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['history', '--config', str(link_cfg), '--json']), 2)
        self.assertTrue(self.mcp_tool('list_reports', {'config': str(link_cfg)})[0])

        # Named pipe (FIFO) is refused immediately without blocking
        fifo = self.out / 'alerts.jsonl'
        os.mkfifo(fifo)
        try:
            code, payload, _ = self.run_cli('history')
            self.assertEqual(code, 2)
            self.assertEqual(payload['status'], 'failed')
        finally:
            fifo.unlink()

    def test_corrupt_and_non_dict_reports_fail_cleanly(self):
        for payload in (b'{not-json\n', b'[]\n', b'"text"\n', b'123\n', b'{}\n', b'\xff\n'):
            with self.subTest(journal=payload):
                (self.out / 'alerts.jsonl').write_bytes(payload)
                code, out, _ = self.run_cli('history')
                self.assertEqual(code, 2)
                self.assertEqual(out['status'], 'failed')
                failed, mcp_out = self.mcp_tool('list_reports')
                self.assertTrue(failed)
                self.assertEqual(mcp_out['status'], 'failed')
        (self.out / 'alerts.jsonl').unlink()

        for payload in (b'{not-json', b'[]', b'42', b'{}', b'{"findings": [123]}'):
            with self.subTest(standalone=payload):
                target = self.out / f'{STAMP_1}.json'
                target.write_bytes(payload)
                code, out, _ = self.run_cli('history')
                self.assertEqual(code, 2)
                self.assertEqual(out['status'], 'failed')
                failed, mcp_out = self.mcp_tool('list_reports')
                self.assertTrue(failed)
                self.assertEqual(mcp_out['status'], 'failed')
                target.unlink()

    def test_strictly_read_only_invariance_and_mcp_tools(self):
        self.write_journal([
            _journal_row(STAMP_1, [
                _summary(2),
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.3': [80]}),
            _journal_row(STAMP_2, [
                _summary(2),
                {'category': 'new_ports', 'ip': '192.168.247.3', 'ports': [80, 443]},
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh'},
                {'category': 'service', 'ip': '192.168.247.3', 'port': 443, 'service': 'https'},
            ], mode='deep', hosts={SCAN_HOST: [22], '192.168.247.3': [80, 443]}),
        ])
        (self.out / 'baseline.json').write_text(json.dumps({'hosts': {SCAN_HOST: [22]}}))
        (self.out / 'state.json').write_text(json.dumps({'report_timestamp': STAMP_2}))
        before = self.snapshot_tree()

        self.assertEqual(self.run_cli('history')[0], 0)
        self.assertEqual(self.run_cli('diff')[0], 1)

        failed, listed = self.mcp_tool('list_reports', {'limit': 1})
        self.assertFalse(failed)
        self.assertEqual(listed['total'], 2)
        self.assertTrue(listed['truncated'])
        self.assertEqual([r['report_id'] for r in listed['reports']], [STAMP_2])

        # Explicit config override works even when server starts without --config
        failed, diffed = self.mcp_tool('diff_reports', {'config': str(self.config_path)}, path='')
        self.assertFalse(failed)
        self.assertEqual(diffed['exit_code'], 1)
        self.assertEqual([f['category'] for f in diffed['findings']['added']], ['new_ports'])
        self.assertEqual([(s['host'], s['port']) for s in diffed['inventory']['services_added']], [('192.168.247.3', 443)])

        # Strict MCP argument schema validation
        for tool_name, bad_args in (
            ('list_reports', {'limit': 0}),
            ('list_reports', {'limit': mcp.MAX_REPORTS + 1}),
            ('list_reports', {'limit': True}),
            ('list_reports', {'config': 'relative/config.json'}),
            ('list_reports', {'config': '/tmp/bad\x00cfg.json'}),
            ('list_reports', {'extra': 1}),
            ('diff_reports', {'from_report': 'bad'}),
            ('diff_reports', {'to_report': '../alerts.jsonl'}),
            ('diff_reports', {'config': 'relative.json'}),
            ('diff_reports', {'unknown': True}),
        ):
            with self.subTest(tool=tool_name, args=bad_args):
                self.assertEqual(self.mcp_call(tool_name, bad_args)['error']['code'], -32602)

        # Bounded MCP response cap applies to diff_reports
        with patch.object(mcp, 'MAX_RESPONSE', 64):
            [capped] = self.rpc({'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call',
                                 'params': {'name': 'diff_reports', 'arguments': {}}})
        self.assertTrue(capped['result']['isError'])
        self.assertEqual(capped['result']['structuredContent'], {'status': 'failed', 'error_type': 'ResultTooLarge'})

        # Zero mutations anywhere on disk
        self.assertEqual(self.snapshot_tree(), before)
        self.assertFalse((self.out / '.lock').exists())

    def test_real_scan_records_mode_and_hosts_for_history_and_diff(self):
        c = scan.config(self.settings)
        report.atomic_json(self.out / 'baseline.json', {'fingerprint': c['_fingerprint'], 'hosts': {SCAN_HOST: [22]}})
        t0 = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)
        snapshots = [
            ({SCAN_HOST: [22]}, []),
            ({SCAN_HOST: [22], '192.168.247.4': [8080]}, [
                {'category': 'service', 'ip': '192.168.247.4', 'port': 8080, 'service': 'http'},
            ]),
        ]
        for idx, (snap, obs) in enumerate(snapshots):
            with (patch.object(cli, 'scan', return_value=(snap, obs)),
                  patch.object(cli, 'collect', return_value=({}, [])),
                  patch.object(cli, 'lan_macs', return_value={}),
                  patch.object(cli.wizard, 'observed_peers', return_value=[]),
                  patch.object(report.datetime, 'datetime', wraps=datetime) as clock,
                  contextlib.redirect_stdout(io.StringIO()),
                  contextlib.redirect_stderr(io.StringIO())):
                clock.now.return_value = t0 + timedelta(minutes=idx)
                cli.main(['scan', '--deep', '--json', '--config', str(self.config_path)])

        code, listed, _ = self.run_cli('history')
        self.assertEqual(code, 0)
        self.assertEqual(len(listed['reports']), 2)
        self.assertEqual([r['mode'] for r in listed['reports']], ['deep', 'deep'])
        self.assertEqual([r['hosts_count'] for r in listed['reports']], [2, 1])
        self.assertEqual([r['services_count'] for r in listed['reports']], [2, 1])

        code, diffed, _ = self.run_cli('diff')
        self.assertEqual(code, 1)
        self.assertEqual(diffed['inventory']['hosts_added'], ['192.168.247.4'])
        self.assertEqual([(s['host'], s['port'], s['service']) for s in diffed['inventory']['services_added']],
                         [('192.168.247.4', 8080, 'http')])
        self.assertEqual({f['category'] for f in diffed['findings']['added']}, {'new_device', 'new_ports'})

    def test_deep_to_quick_sets_coverage_warning_and_quick_to_quick_diffs_ports(self):
        self.write_journal([
            _journal_row(STAMP_1, [
                _summary(1),
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh', 'product': 'OpenSSH'},
                {'category': 'risky_service', 'ip': SCAN_HOST, 'port': 22, 'rule': 'ssh-password',
                 'service': 'ssh', 'title': 'SSH password auth', 'reason': 'Password login enabled'},
            ], mode='deep', hosts={SCAN_HOST: [22]}),
            _journal_row(STAMP_2, [
                _summary(1),
            ], mode='quick', hosts={SCAN_HOST: [22]}),
            _journal_row(STAMP_3, [
                _summary(1),
                {'category': 'new_ports', 'ip': SCAN_HOST, 'ports': [8080]},
            ], mode='quick', hosts={SCAN_HOST: [22, 8080]}),
        ])

        # Deep -> quick: TCP/22 is still open so SSH must not be reported as removed; coverage_warning must be True
        code, deep_to_quick, _ = self.run_cli('diff', STAMP_1, STAMP_2)
        self.assertEqual(code, 0)
        self.assertTrue(deep_to_quick['coverage_warning'])
        self.assertIn('deep -> quick', deep_to_quick['coverage_warning_message'])
        self.assertEqual(deep_to_quick['inventory']['services_removed'], [])
        self.assertEqual(deep_to_quick['inventory']['services_added'], [])

        # Quick -> deep: also sets coverage_warning
        code, quick_to_deep, _ = self.run_cli('diff', STAMP_2, STAMP_1)
        self.assertEqual(code, 1)
        self.assertTrue(quick_to_deep['coverage_warning'])
        self.assertIn('quick -> deep', quick_to_deep['coverage_warning_message'])
        self.assertEqual(quick_to_deep['inventory']['services_removed'], [])
        self.assertEqual(quick_to_deep['inventory']['services_added'], [])

        # Quick -> quick: newly opened port 8080 appears in services_added; no spurious coverage_warning
        code, quick_added, _ = self.run_cli('diff', STAMP_2, STAMP_3)
        self.assertEqual(code, 1)
        self.assertFalse(quick_added['coverage_warning'])
        self.assertEqual(quick_added['inventory']['services_added'],
                         [{'host': SCAN_HOST, 'port': 8080, 'protocol': 'tcp'}])
        self.assertEqual(quick_added['inventory']['services_removed'], [])

        # Quick -> quick (reverse): closed port 8080 appears in services_removed
        code, quick_removed, _ = self.run_cli('diff', STAMP_3, STAMP_2)
        self.assertEqual(code, 0)
        self.assertFalse(quick_removed['coverage_warning'])
        self.assertEqual(quick_removed['inventory']['services_removed'],
                         [{'host': SCAN_HOST, 'port': 8080, 'protocol': 'tcp'}])
        self.assertEqual(quick_removed['inventory']['services_added'], [])

    def test_removing_duplicate_finding_does_not_trigger_false_escalation(self):
        burst_6 = {'category': 'login_burst', 'host': 'scanner', 'kind': 'auth',
                   'client_ip': '192.0.2.10', 'count': 6, 'window_seconds': 60}
        burst_9 = {'category': 'login_burst', 'host': 'scanner', 'kind': 'auth',
                   'client_ip': '192.0.2.10', 'count': 9, 'window_seconds': 60}
        burst_12 = {'category': 'login_burst', 'host': 'scanner', 'kind': 'auth',
                    'client_ip': '192.0.2.10', 'count': 12, 'window_seconds': 60}
        self.write_journal([
            _journal_row(STAMP_1, [_summary(1), burst_6, burst_9], mode='quick', hosts={SCAN_HOST: [22]}),
            _journal_row(STAMP_2, [_summary(1), burst_9], mode='quick', hosts={SCAN_HOST: [22]}),
            _journal_row(STAMP_3, [_summary(1), burst_9, burst_12], mode='quick', hosts={SCAN_HOST: [22]}),
        ])

        # Removing count 6 while count 9 remains must report only removed=[6] and exit 0 (no false 6->9 escalation)
        code, removed_dup, _ = self.run_cli('diff', STAMP_1, STAMP_2)
        self.assertEqual(code, 0)
        self.assertEqual(removed_dup['status'], 'clean')
        self.assertEqual(removed_dup['findings']['changed'], [])
        self.assertEqual(removed_dup['findings']['added'], [])
        self.assertEqual([f['count'] for f in removed_dup['findings']['removed']], [6])
        self.assertEqual(removed_dup['summary']['findings_escalated'], 0)

        # Adding duplicate count 6 while count 9 remains reports only added=[6] and exit 1
        code, added_dup, _ = self.run_cli('diff', STAMP_2, STAMP_1)
        self.assertEqual(code, 1)
        self.assertEqual(added_dup['findings']['changed'], [])
        self.assertEqual(added_dup['findings']['removed'], [])
        self.assertEqual([f['count'] for f in added_dup['findings']['added']], [6])

        # Escalating count 6 -> 12 while count 9 stays unchanged cancels count 9 and flags 6 -> 12 escalation
        code, escalated_dup, _ = self.run_cli('diff', STAMP_1, STAMP_3)
        self.assertEqual(code, 1)
        self.assertEqual(escalated_dup['findings']['added'], [])
        self.assertEqual(escalated_dup['findings']['removed'], [])
        self.assertEqual(len(escalated_dup['findings']['changed']), 1)
        self.assertTrue(escalated_dup['findings']['changed'][0]['escalated'])
        self.assertEqual(escalated_dup['findings']['changed'][0]['changes']['count'], {'from': 6, 'to': 12})

    def test_large_retained_journal_over_16mib_streams_for_history_and_diff(self):
        # Build a valid retained journal > 18 MiB (50 reports x ~396 KiB each)
        t0 = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
        journal_path = self.out / 'alerts.jsonl'
        base_services = [
            {'category': 'service', 'ip': f'192.168.{(i // 250) + 1}.{(i % 250) + 1}',
             'port': (i % 1000) + 1000, 'service': 'http', 'product': 'nginx', 'version': '1.26.0'}
            for i in range(3600)
        ]
        with journal_path.open('wb') as out:
            for idx in range(50):
                stamp = (t0 + timedelta(hours=idx)).strftime(report.ARCHIVE_STAMP)
                findings = [_summary(1), *base_services]
                if idx == 49:
                    findings.append({'category': 'new_device', 'ip': '192.168.247.99'})
                row = {
                    'timestamp': stamp,
                    'mode': 'deep',
                    'hosts': {SCAN_HOST: [22]},
                    'scanner_peak_rss_kib': 4096,
                    'findings': findings,
                    'model_explanations': {},
                }
                out.write((json.dumps(row, separators=(',', ':')) + '\n').encode('utf-8'))

        self.assertGreater(journal_path.stat().st_size, 18 * 1024 * 1024)

        code, listed, _ = self.run_cli('history', '--limit', '1')
        self.assertEqual(code, 0)
        self.assertEqual(listed['total'], 50)
        self.assertTrue(listed['truncated'])
        self.assertEqual(len(listed['reports']), 1)
        self.assertTrue(listed['reports'][0]['is_latest'])
        self.assertEqual(listed['reports'][0]['findings_count'], 1)

        code, diffed, _ = self.run_cli('diff')
        self.assertEqual(code, 1)
        self.assertEqual([f['category'] for f in diffed['findings']['added']], ['new_device'])

        failed, mcp_listed = self.mcp_tool('list_reports', {'limit': 1})
        self.assertFalse(failed)
        self.assertEqual(mcp_listed['total'], 50)
        failed, mcp_diffed = self.mcp_tool('diff_reports')
        self.assertFalse(failed)
        self.assertEqual(mcp_diffed['exit_code'], 1)

    def test_symlinked_ancestor_directory_of_output_dir_and_config_is_refused(self):
        real_parent = self.root / 'real-parent'
        real_store = real_parent / 'reports'
        real_store.mkdir(parents=True, mode=0o700)
        (real_store / 'alerts.jsonl').write_text(
            json.dumps(_journal_row(STAMP_1, [_summary(1)], mode='quick', hosts={SCAN_HOST: [22]})) + '\n'
            + json.dumps(_journal_row(STAMP_2, [_summary(1)], mode='quick', hosts={SCAN_HOST: [22]})) + '\n'
        )
        link_parent = self.root / 'link-parent'
        link_parent.symlink_to(real_parent)

        # Existing store accessed through a symlinked parent directory
        self.settings['output_dir'] = str(link_parent / 'reports')
        self.config_path.write_text(json.dumps(self.settings))
        code, payload, err = self.run_cli('history')
        self.assertEqual(code, 2)
        self.assertEqual(payload['status'], 'failed')
        self.assertIn('symlink', err.lower())
        self.assertEqual(self.run_cli('diff')[0], 2)
        self.assertTrue(self.mcp_tool('list_reports')[0])
        self.assertTrue(self.mcp_tool('diff_reports')[0])

        # Nonexistent child under a symlinked parent directory must still refuse (not return empty history)
        self.settings['output_dir'] = str(link_parent / 'missing-child')
        self.config_path.write_text(json.dumps(self.settings))
        self.assertEqual(self.run_cli('history')[0], 2)
        self.assertTrue(self.mcp_tool('list_reports')[0])

        # Config file under a symlinked parent directory must also be refused
        self.settings['output_dir'] = str(real_store)
        (real_parent / 'config.json').write_text(json.dumps(self.settings))
        linked_cfg = link_parent / 'config.json'
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['history', '--config', str(linked_cfg), '--json']), 2)
            self.assertEqual(cli.main(['diff', '--config', str(linked_cfg), '--json']), 2)
        self.assertTrue(self.mcp_tool('list_reports', {'config': str(linked_cfg)})[0])
        self.assertTrue(self.mcp_tool('diff_reports', {'config': str(linked_cfg)})[0])

    def test_legacy_reports_missing_mode_or_hosts_set_coverage_warning(self):
        # STAMP_1: legacy report (no mode, no hosts)
        # STAMP_2: complete quick report (mode='quick', hosts={SCAN_HOST: [22]})
        # STAMP_3: complete deep report (mode='deep', hosts={SCAN_HOST: [22, 443]}, service on 22)
        # STAMP_4: legacy archive with service on 22 (no mode, no hosts — TCP/443 absent from metadata)
        stamp_4 = '20261120T130000.000000Z'
        self.write_journal([
            _journal_row(STAMP_1, [_summary(1)]),
            _journal_row(STAMP_2, [_summary(1)], mode='quick', hosts={SCAN_HOST: [22]}),
            _journal_row(STAMP_3, [
                _summary(1),
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh'},
            ], mode='deep', hosts={SCAN_HOST: [22, 443]}),
            _journal_row(stamp_4, [
                _summary(1),
                {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh'},
            ]),
        ])

        # legacy -> quick: CLI and MCP must both set coverage_warning: True
        code, legacy_to_quick, _ = self.run_cli('diff', STAMP_1, STAMP_2)
        self.assertEqual(code, 0)
        self.assertTrue(legacy_to_quick['coverage_warning'])
        self.assertIn('legacy', legacy_to_quick['coverage_warning_message'].lower())
        self.assertIn('host port inventory', legacy_to_quick['coverage_warning_message'].lower())
        failed, mcp_l2q = self.mcp_tool('diff_reports', {'from_report': STAMP_1, 'to_report': STAMP_2})
        self.assertFalse(failed)
        self.assertTrue(mcp_l2q['coverage_warning'])
        self.assertEqual(mcp_l2q['coverage_warning_message'], legacy_to_quick['coverage_warning_message'])

        # deep -> legacy (missing hosts so TCP/443 appears removed): CLI and MCP must set coverage_warning: True
        code, deep_to_legacy, _ = self.run_cli('diff', STAMP_3, stamp_4)
        self.assertEqual(code, 0)
        self.assertEqual([(s['host'], s['port']) for s in deep_to_legacy['inventory']['services_removed']],
                         [(SCAN_HOST, 443)])
        self.assertTrue(deep_to_legacy['coverage_warning'])
        self.assertIn('legacy', deep_to_legacy['coverage_warning_message'].lower())
        self.assertIn('host port inventory', deep_to_legacy['coverage_warning_message'].lower())
        failed, mcp_d2l = self.mcp_tool('diff_reports', {'from_report': STAMP_3, 'to_report': stamp_4})
        self.assertFalse(failed)
        self.assertTrue(mcp_d2l['coverage_warning'])
        self.assertEqual(mcp_d2l['coverage_warning_message'], deep_to_legacy['coverage_warning_message'])

        # Even when both reports have explicit mode='deep', missing hosts on one side still sets coverage_warning
        stamp_5 = '20261120T140000.000000Z'
        (self.out / f'{stamp_5}.json').write_text(json.dumps({
            'profile': 'deep',
            'findings': [_summary(1), {'category': 'service', 'ip': SCAN_HOST, 'port': 22, 'service': 'ssh'}],
        }))
        code, asym_hosts, _ = self.run_cli('diff', STAMP_3, stamp_5)
        self.assertEqual(code, 0)
        self.assertTrue(asym_hosts['coverage_warning'])
        self.assertIn('host port inventory', asym_hosts['coverage_warning_message'].lower())

    def test_standalone_json_archives_and_host_listeners(self):
        (self.out / f'{STAMP_1}.json').write_text(json.dumps({
            'schema_version': 1,
            'profile': 'quick',
            'timestamp': '2026-11-20T10:00:00.000000Z',
            'findings': [
                _summary(1),
                {'category': 'host_listener', 'protocol': 'tcp', 'address': '127.0.0.1', 'port': 8080,
                 'process': 'api', 'scope': 'this machine only'},
            ],
        }))
        (self.out / f'{STAMP_2}.json').write_text(json.dumps({
            'schema_version': 1,
            'profile': 'quick',
            'timestamp': '2026-11-20T11:00:00.000000Z',
            'findings': [
                _summary(1),
                {'category': 'host_listener', 'protocol': 'udp', 'address': '0.0.0.0', 'port': 5353,
                 'process': 'avahi', 'scope': 'this machine only'},
            ],
        }))
        code, listed, _ = self.run_cli('history')
        self.assertEqual(code, 0)
        self.assertEqual([r['report_id'] for r in listed['reports']], [STAMP_2, STAMP_1])
        self.assertEqual([r['services_count'] for r in listed['reports']], [1, 1])

        code, diffed, _ = self.run_cli('diff')
        self.assertEqual(code, 0)
        self.assertEqual([(s['port'], s['protocol'], s.get('service')) for s in diffed['inventory']['services_added']],
                         [(5353, 'udp', 'avahi')])
        self.assertEqual([(s['port'], s['protocol'], s.get('service')) for s in diffed['inventory']['services_removed']],
                         [(8080, 'tcp', 'api')])


if __name__ == '__main__':
    unittest.main()
