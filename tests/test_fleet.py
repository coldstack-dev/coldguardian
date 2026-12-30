from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from coldguardian import cli, fleet, mcp, scan, sinks
from test_retention_churn import LAN, SCANNER
from test_scan_report import SCHEMA, matches_contract


EDGE = 'edge.example.test'
STORE = 'storage.example.test'
UNIT = '/etc/systemd/system/fixture.service'

FAKE_SSH = """
import os
from pathlib import Path
import sys

from coldguardian import cli, hostwatch

args = sys.argv[1:]
assert args[-3] == '--'
assert args[-1] == 'PYTHONDONTWRITEBYTECODE=1 coldguardian host-watch-probe'
assert all(option in args[:-3] for option in (
    '-T', 'BatchMode=yes', 'StrictHostKeyChecking=yes', 'ClearAllForwardings=yes', 'ForwardAgent=no',
))
root = Path(os.environ['FLEET_FIXTURE_ROOT']) / args[-2]
if not root.is_dir():
    print('internal diagnostic for ' + args[-2], file=sys.stderr)
    sys.exit(255)
hostwatch.ROOT = root
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.exit(cli.main(['host-watch-probe']))
"""


class FleetCLITests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.root / 'reports'
        self.path = self.root / 'config.json'
        tools = self.root / 'bin'
        tools.mkdir()
        ssh = tools / 'ssh'
        ssh.write_text(f'#!{sys.executable} -B\n' + FAKE_SSH)
        ssh.chmod(0o700)
        ss = tools / 'ss'
        ss.write_text('''#!/bin/sh
[ "$*" = "-H -tulpn" ] || exit 1
printf '%s\\n' 'tcp LISTEN 0 1 192.0.2.10:443 0.0.0.0:* users:(("fixture",pid=42,fd=3))'
''')
        ss.chmod(0o700)
        for destination in (EDGE, STORE):
            machine = self.root / destination
            exe = machine / 'proc/42/exe'
            exe.parent.mkdir(parents=True)
            exe.symlink_to('/usr/bin/fixture')
            self.write_unit(destination, destination)
        settings = dict(lan_cidr=str(LAN), hosts={'scanner': SCANNER}, output_dir=str(self.out),
                        ports='443', auth_paths=[], ntfy=None, level='high',
                        fleet_hosts={'edge': EDGE, 'storage': STORE},
                        alerts=[{'kind': 'webhook', 'url': 'https://alerts.example.test/fixture'}])
        self.path.write_text(json.dumps(settings))
        self.enterContext(patch.dict(os.environ, {
            'PATH': str(tools) + os.pathsep + os.environ['PATH'],
            'PYTHONPATH': str(Path(cli.__file__).resolve().parents[1]),
            'FLEET_FIXTURE_ROOT': str(self.root),
        }))
        self.enterContext(patch.object(cli, 'scan', return_value=({SCANNER: [443]}, [])))
        self.enterContext(patch.object(cli, 'lan_macs', return_value={}))
        self.enterContext(patch.object(cli, 'collect', return_value=({}, [])))
        self.post = self.enterContext(patch.object(sinks, 'post', return_value={'status': 'accepted'}))

    def write_unit(self, destination, value):
        path = self.root / destination / UNIT.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def run_cli(self, expected, *args):
        with redirect_stdout(io.StringIO()) as output:
            code = cli.main(['--config', str(self.path), *args])
        self.assertEqual(code, expected, output.getvalue())
        return output.getvalue()

    def scan(self, expected, *args):
        doc = json.loads(self.run_cli(expected, 'scan', *args, '--json'))
        self.assertTrue(matches_contract(doc, json.loads(SCHEMA.read_text())), doc)
        return doc['findings']

    def state(self, filename='state.json'):
        return json.loads((self.out / filename).read_text())

    def enroll(self):
        self.scan(2, '--fleet')
        self.run_cli(0, '--approve-baseline')
        self.scan(0, '--fleet')

    def statuses(self, expected):
        doc = json.loads(self.run_cli(expected, 'status', '--json'))
        schema = json.loads(SCHEMA.with_name('command-outcome.schema.json').read_text())
        self.assertTrue(matches_contract(doc, schema), doc)
        return doc['fleet_host_watch']

    def test_read_only_collection_and_isolated_drift_and_alerts(self):
        self.enroll()
        baseline = self.state('baseline.json')['fleet_persistence']
        self.assertEqual({label: entry['hashes'] for label, entry in baseline.items()}, {
            'edge': {UNIT: hashlib.sha256(EDGE.encode()).hexdigest()},
            'storage': {UNIT: hashlib.sha256(STORE.encode()).hexdigest()},
        })
        for destination in (EDGE, STORE):
            files = {str(p.relative_to(self.root / destination)) for p in
                     (self.root / destination).rglob('*') if p.is_symlink() or p.is_file()}
            self.assertEqual(files, {'proc/42/exe', UNIT.lstrip('/')})
            self.assertEqual((self.root / destination / UNIT.lstrip('/')).read_text(), destination)
        self.write_unit(EDGE, 'same update')
        with patch.object(sinks, 'MIN_INTERVAL', 0):
            rows = self.scan(1, '--fleet')
        self.assertEqual([(f['host'], f['port']) for f in rows if f['category'] == 'host_listener'],
                         [('edge', 443), ('storage', 443)])
        self.assertEqual([(f['host'], f['path']) for f in rows if f['category'] == 'persistence_drift'],
                         [('edge', UNIT)])
        drift, = [f for f in rows if f['category'] == 'persistence_drift']
        self.assertEqual(self.post.call_args.args[1]['alerts'], [
            {'events': ['baseline_drift'], 'fleet_host': 'edge', 'count': 1, 'finding_id': drift['finding_id']},
        ])
        self.run_cli(0, 'approve', drift['finding_id'], '--reason', 'Reviewed fixture change')
        self.assertEqual(self.state('baseline.json')['fleet_persistence'], baseline)
        self.write_unit(STORE, 'same update')
        with patch.object(sinks, 'MIN_INTERVAL', 0):
            rows = self.scan(1, '--fleet')
        drift = [f for f in rows if f['category'] == 'persistence_drift']
        self.assertEqual([(f['host'], f['change']) for f in drift], [('edge', 'changed'), ('storage', 'changed')])
        alert, = self.post.call_args.args[1]['alerts']
        self.assertEqual(alert, {'events': ['baseline_drift'], 'fleet_host': 'storage',
                                 'count': 1, 'finding_id': drift[1]['finding_id']})
        rendered = (self.out / 'latest.md').read_text()
        self.assertIn('Host watch on edge: ok.', rendered)
        self.assertIn('Persistence file changed on storage:', rendered)

    def test_offline_host_does_not_replace_reference_or_block_other_hosts(self):
        self.enroll()
        before = self.state('baseline.json')['fleet_persistence']
        (self.root / STORE).rename(self.root / 'offline')
        self.write_unit(EDGE, 'updated')
        rows = self.scan(1, '--fleet')
        self.assertEqual([(f['host'], f['status']) for f in rows if f['category'] == 'source_summary'],
                         [('edge', 'ok'), ('storage', 'unreachable')])
        [failure] = [row for row in rows if row.get('component') == 'fleet_unreachable']
        self.assertEqual((failure['host'], failure['error_type']), ('storage', 'SSHExit'))
        snapshot = self.state()['snapshot']
        self.assertTrue(snapshot['complete'])
        self.assertEqual(set(snapshot['fleet_persistence']), {'edge'})
        self.assertNotIn('internal diagnostic', (self.out / 'latest.md').read_text())
        self.assertEqual(self.statuses(2), [
            {'host': 'edge', 'status': 'ok', 'coverage_complete': True},
            {'host': 'storage', 'status': 'unreachable', 'coverage_complete': False},
        ])
        self.run_cli(0, '--approve-baseline')
        after = self.state('baseline.json')['fleet_persistence']
        self.assertEqual(after['storage'], before['storage'])
        self.assertEqual(after['edge']['hashes'], {UNIT: hashlib.sha256(b'updated').hexdigest()})
        self.scan(2, '--fleet')
        self.scan(0, '--host', 'edge')
        self.assertEqual(self.statuses(2)[1]['status'], 'unreachable')

    def test_partial_read_and_destination_change_preserve_other_references(self):
        self.enroll()
        before = self.state('baseline.json')['fleet_persistence']
        unit = self.root / EDGE / UNIT.lstrip('/')
        unit.unlink()
        unit.mkdir()
        rows = self.scan(2, '--host', 'edge')
        self.assertIn(('edge', 'fleet_persistence'), [(f.get('host'), f.get('component')) for f in rows])
        self.run_cli(0, '--approve-baseline')
        self.assertEqual(self.state('baseline.json')['fleet_persistence'], before)

        settings = json.loads(self.path.read_text())
        settings['fleet_hosts']['edge'] = 'new-edge.example.test'
        self.path.write_text(json.dumps(settings))
        self.assertEqual(self.statuses(2)[0]['status'], 'not_scanned')
        self.write_unit('new-edge.example.test', 'new destination')
        rows = self.scan(2, '--host', 'edge')
        self.assertIn(('edge', 'fleet_baseline'), [(f.get('host'), f.get('component')) for f in rows])
        self.assertEqual([f for f in rows if f['category'] == 'persistence_drift'], [])
        self.run_cli(0, '--approve-baseline')
        after = self.state('baseline.json')['fleet_persistence']
        self.assertEqual(after['edge']['ssh'], 'new-edge.example.test')
        self.assertEqual(after['storage'], before['storage'])

    def test_mcp_reads_saved_status_without_spawning_or_writing(self):
        self.enroll()
        request = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                              'params': {'name': 'guardian_status'}})
        output = io.BytesIO()
        before = {p.name: p.read_bytes() for p in self.out.iterdir()}
        with patch('subprocess.Popen', side_effect=AssertionError('MCP tried to start a collector')):
            self.assertEqual(mcp.serve(str(self.path), io.BytesIO(request.encode() + b'\n'), output), 0)
        reply = json.loads(output.getvalue())
        self.assertFalse(reply['result']['isError'])
        summaries = reply['result']['structuredContent']['fleet_host_watch']
        self.assertEqual(summaries, [
            {'host': 'edge', 'status': 'ok', 'coverage_complete': True},
            {'host': 'storage', 'status': 'ok', 'coverage_complete': True},
        ])
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, before)
        self.assertNotIn(EDGE.encode(), output.getvalue())
        self.assertNotIn(UNIT.encode(), output.getvalue())

    def test_plain_scan_does_not_collect_and_unknown_label_does_not_start_scan(self):
        with patch('subprocess.Popen', side_effect=AssertionError('unrequested SSH')):
            self.scan(2)
            self.run_cli(0, '--approve-baseline')
            self.assertEqual([f['category'] for f in self.scan(0)], ['scan_summary'])
            self.assertEqual([r['status'] for r in self.statuses(2)], ['not_scanned', 'not_scanned'])
        with patch.object(cli, 'scan', side_effect=AssertionError('unknown label started a network scan')):
            rows = self.scan(2, '--host', 'unknown')
        self.assertEqual([f['component'] for f in rows], ['configuration_or_io'])


class FleetTransportTests(unittest.TestCase):
    def fetch(self, script):
        with patch.object(fleet, 'ssh_args', return_value=[sys.executable, '-c', script]):
            return fleet.fetch('edge.example.test')

    def test_config_and_transport_reject_injection_values(self):
        base = dict(lan_cidr=str(LAN), hosts={'scanner': SCANNER}, ports='443')
        for bad in ('-oProxyCommand=fixture', '-edge', '', 'edge host', 'edge\n', 'edge\x00', 'edge\t',
                    'name@edge', 'edge;fixture', 'edge\u200b', None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    scan.config(dict(base, fleet_hosts={'edge': bad}))
                with self.assertRaises(ValueError):
                    scan.config(dict(base, fleet_hosts={bad: EDGE}))
                with patch('subprocess.Popen', side_effect=AssertionError('bad alias executed')):
                    self.assertEqual(fleet.fetch(bad), ('error', None, 'ValueError'))

    def test_probe_refuses_write_modes(self):
        for args in (['--approve-baseline'], ['--config', 'fixture.json']):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                cli.main([*args, 'host-watch-probe'])
            self.assertEqual(error.exception.code, 2)

    def test_output_is_capped_on_each_pipe(self):
        for fd in (1, 2):
            with self.subTest(fd=fd), patch.object(fleet, 'STDOUT_LIMIT', 4096), patch.object(fleet, 'STDERR_LIMIT', 4096):
                result = self.fetch(f'import os; os.write({fd}, b"x" * 4097)')
                self.assertEqual(result, ('error', None, 'OutputLimit'))
        payload = {'version': 1, 'listeners': [], 'hashes': {}, 'readable': True, 'attributed': True}
        probe = json.dumps(payload).encode().ljust(4096)
        with patch.object(fleet, 'STDOUT_LIMIT', 4096), patch.object(fleet, 'STDERR_LIMIT', 4096):
            result = self.fetch(f'import os; os.write(1, {probe!r}); os.write(2, b"x" * 4096)')
        self.assertEqual(result, ('ok', payload, None))

    def test_one_deadline_covers_busy_pipes_and_wait_after_eof(self):
        for action in ('while True: os.write(1, b"x"); time.sleep(0.05)',
                       'os.close(1); os.close(2); time.sleep(6)'):
            with self.subTest(action=action), patch.object(fleet, 'DEADLINE', 0.3):
                start = time.monotonic()
                self.assertEqual(self.fetch('import os, time\n' + action), ('unreachable', None, 'TimeoutError'))
                self.assertLess(time.monotonic() - start, 3)

    def test_malformed_remote_payload_cannot_enter_state(self):
        good = '{"version":1,"listeners":[],"hashes":{},"readable":true,"attributed":true}'
        for raw in (good.replace('"version":1', '"version":true'),
                    good.replace('"hashes":{}', '"hashes":{"relative":"bad"}'),
                    good.replace('"readable":true', '"readable":true,"readable":false'),
                    good.replace('"listeners":[]', '"listeners":[{"category":"coverage"}]'),
                    good + 'extra'):
            with self.subTest(raw=raw):
                self.assertEqual(self.fetch(f'print({raw!r})')[:2], ('error', None))

    def test_collection_limits_concurrent_hosts_and_saves_healthy_result_after_timeout(self):
        active = 0
        peak = 0
        lock = threading.Lock()
        barrier = threading.Barrier(2, timeout=3)

        def fetch(host):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(active, peak)
            try:
                barrier.wait()
                if host == EDGE:
                    return 'unreachable', None, 'TimeoutError'
                return 'ok', {'listeners': [], 'hashes': {}, 'attributed': True, 'readable': True}, None
            finally:
                with lock:
                    active -= 1

        hosts = {'edge': EDGE, **{f'node-{num}': f'node-{num}.example.test' for num in range(5)}}
        with patch.object(fleet, 'MAX_PARALLEL', 2), patch.object(fleet, 'fetch', side_effect=fetch):
            rows, summaries, snapshots = fleet.collect(hosts, {})
        self.assertEqual(peak, 2)
        self.assertEqual(summaries['edge']['status'], 'unreachable')
        self.assertEqual(set(snapshots), hosts.keys() - {'edge'})
        self.assertEqual(sum(f['category'] == 'source_summary' for f in rows), 6)
