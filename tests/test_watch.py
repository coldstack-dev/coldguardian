from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import datetime
import io
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from coldguardian import cli, hostwatch, notify, report, sinks, watch, wizard


MAC = '02:00:00:00:00:01'
NEXT_MAC = '02:00:00:00:00:02'
NEIGHBOR = {'ip': '192.0.2.10', 'mac': MAC, 'interface': 'eth0', 'state': 'STALE'}
NDP = dict(NEIGHBOR, ip='fe80::1')
TCP = b'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("example",pid=42,fd=3))\n'
UDP = b'udp UNCONN 0 0 [::]:5353 [::]:*\n'
LOOPBACK = b'tcp LISTEN 0 128 [::1]:9000 [::]:*\n'


class CollectorTests(unittest.TestCase):
    def test_proc_arp_requires_complete_unicast_mac(self):
        raw = f"""IP address       HW type     Flags       HW address            Mask     Device
192.0.2.10       0x1         0x2         {MAC}     *        eth0
192.0.2.11       0x1         0x6         {NEXT_MAC}     *        eth0
192.0.2.12       0x1         0x0         {MAC}     *        eth0
192.0.2.13       0x1         0x2         00:00:00:00:00:00     *        eth0
192.0.2.14       0x1         0x2         01:00:00:00:00:00     *        eth0
not an arp row
"""
        self.assertEqual(list(watch.parse_proc_arp(raw)), [
            dict(NEIGHBOR, state='COMPLETE'), dict(NEIGHBOR, ip='192.0.2.11', mac=NEXT_MAC, state='PERMANENT'),
        ])

    def test_ip_neighbor_ipv4_ipv6_and_failed_states(self):
        raw = json.dumps([
            {'dst': '192.0.2.10', 'dev': 'eth0', 'lladdr': MAC, 'state': ['STALE']},
            {'dst': 'fe80:0::1', 'dev': 'eth0', 'lladdr': MAC, 'state': 'reachable'},
            *({'dst': '192.0.2.20', 'dev': 'eth0', 'lladdr': MAC, 'state': [state]}
              for state in ('INCOMPLETE', 'FAILED', 'NONE')),
            {'dst': '192.0.2.21', 'dev': 'eth0', 'state': ['REACHABLE']},
        ])
        self.assertEqual(list(watch.parse_ip_neighbors(raw)), [NEIGHBOR, dict(NDP, state='REACHABLE')])

    def test_linux_falls_back_to_proc_when_ip_is_missing(self):
        table = f'IP address HW type Flags HW address Mask Device\n192.0.2.10 0x1 0x2 {MAC} * eth0\n'
        with (patch.object(watch.sys, 'platform', 'linux'), patch.object(watch, 'command', side_effect=FileNotFoundError),
              patch.object(watch, 'ARP_TABLE') as proc):
            proc.read_text.return_value = table
            self.assertEqual(watch.collect_neighbors(), watch.Snapshot([dict(NEIGHBOR, state='COMPLETE')], True))
            proc.read_text.side_effect = FileNotFoundError
            self.assertIsNone(watch.collect_neighbors())

    def test_bsd_arp_normalizes_short_octets_and_ignores_incomplete(self):
        lines = b'? (192.0.2.10) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n? (192.0.2.15) at (incomplete) on en0'
        with (patch.object(watch.sys, 'platform', 'darwin'),
              patch.object(watch, 'command', return_value=lines) as command):
            self.assertEqual(watch.collect_neighbors(),
                             watch.Snapshot([dict(NEIGHBOR, interface='en0', state='COMPLETE')], True))
            command.assert_called_once_with(['arp', '-an'], 2)

    def test_tailscale_collects_stable_id_and_dual_stack_ip(self):
        raw = json.dumps({'BackendState': 'Running', 'Peer': {
            'nodekey:example': {'ID': 'stable-id', 'HostName': 'peer.example.test', 'Online': True,
                                'TailscaleIPs': ['fd7a:115c:a1e0::1', '100.64.0.1']},
        }}).encode()
        with patch.object(watch, 'command', return_value=raw) as command:
            self.assertEqual(watch.collect_tailscale(), watch.Snapshot([{
                'peer_id': 'stable-id', 'hostname': 'peer.example.test',
                'online': True, 'tailscale_ips': ['100.64.0.1', 'fd7a:115c:a1e0::1'],
            }]))
            command.assert_called_once_with(['tailscale', 'status', '--json'], 2)
        self.assertEqual(watch.parse_tailscale('{"BackendState":"Running","Peer":null}'), [])

    def test_tailscale_collector_skips_missing_stopped_timed_out_or_bad_response(self):
        for error in (FileNotFoundError(), subprocess.TimeoutExpired('tailscale', 2),
                      subprocess.CalledProcessError(1, 'tailscale')):
            with self.subTest(type=type(error)), patch.object(watch, 'command', side_effect=error):
                self.assertIsNone(watch.collect_tailscale())
        for raw in (b'{"BackendState":"Stopped"}', b'corrupt', b'{"BackendState":"Running","Peer":[]}'):
            with self.subTest(raw=raw), patch.object(watch, 'command', return_value=raw):
                self.assertIsNone(watch.collect_tailscale())

    def test_listener_inventory_skips_absent_or_malformed_socket_table(self):
        with patch.object(hostwatch, 'command', side_effect=FileNotFoundError):
            self.assertIsNone(watch.collect_listeners())
        with patch.object(hostwatch, 'command', return_value=TCP + b'truncated\n'):
            self.assertIsNone(watch.collect_listeners())

    def test_listener_inventory_survives_invalid_bytes_and_newlines_in_process_names(self):
        sockets = TCP.split(b' users:', 1)[0] + b'\n' + UDP
        attributed_udp = UDP.rstrip() + b' users:(("dns-example",pid=43,fd=3))\n'
        enrichment_only = TCP.replace(b':8080', b':8081')
        for name in (b'a\nb', b'caf\xc3'):
            def ss(args, timeout):
                if args[-1] == '-tuln':
                    return sockets
                return TCP.replace(b'"example"', b'"' + name + b'"') + attributed_udp + enrichment_only

            with self.subTest(name=name), patch.object(hostwatch, 'command', side_effect=ss):
                snapshot = watch.collect_listeners()
                self.assertIsNotNone(snapshot)
                self.assertCountEqual([(row['proto'], row['bind_addr'], row['port']) for row in snapshot.rows], [
                    ('tcp', '0.0.0.0', 8080), ('udp', '[::]', 5353),
                ])
                self.assertIn({'proto': 'udp', 'bind_addr': '[::]', 'port': 5353, 'process': 'dns-example'},
                              snapshot.rows)

    def test_listener_inventory_survives_owner_query_timeout(self):
        def ss(args, timeout):
            if args[-1] == '-tuln':
                return UDP
            raise subprocess.TimeoutExpired(args, timeout)

        with patch.object(hostwatch, 'command', side_effect=ss):
            self.assertEqual(watch.collect_listeners(), watch.Snapshot([
                {'proto': 'udp', 'bind_addr': '[::]', 'port': 5353, 'process': None},
            ]))


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.directory / watch.STATE_FILE
        self.configuration = self.directory / 'config.json'
        self.baseline = self.directory / 'baseline.json'
        self.enterContext(patch.object(wizard, 'setup_config', return_value=self.configuration))
        self.enterContext(patch.dict(os.environ, {notify.TOPIC_ENV: ''}))
        os.environ.pop(notify.TOPIC_ENV)

    def run_once(self, sources, *args):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(['watch', '--once', '--interval', '0.5', '--json', '--sources', sources,
                                       '--state-dir', str(self.directory), *args]), 0)
        return json.loads(output.getvalue())

    def configure(self, **settings):
        raw = {'lan_cidr': '192.168.0.0/24', 'hosts': {'example': '192.168.0.2'}, 'ports': '8080',
               'local_host': 'example', 'output_dir': str(self.directory), 'ntfy': None, **settings}
        report.atomic_json(self.configuration, raw)
        return {'fingerprint': cli.config(raw)['_fingerprint'], 'hosts': {'192.168.0.2': [8080]}}

    def test_once_only_runs_selected_sources_and_emits_one_json_object(self):
        def unexpected():
            raise AssertionError('unselected collector ran')

        with patch.dict(watch.COLLECTORS, arp=lambda: watch.Snapshot([NEIGHBOR]),
                        tailscale=unexpected, listeners=unexpected):
            result = self.run_once('arp, arp')
        self.assertEqual(result['schema_version'], 1)
        self.assertIsNotNone(datetime.fromisoformat(result['timestamp']).tzinfo)
        self.assertEqual(result['collected'], {'arp': 1})
        [item] = result['diff']['added_neighbors']
        self.assertEqual({k: item[k] for k in NEIGHBOR}, NEIGHBOR)
        self.assertRegex(item['finding_id'], r'^watch:arp:[a-f0-9]{64}$')

    def test_invalid_intervals_and_sources_exit_two_before_writing_state(self):
        invalid = [
            ['--interval', value] for value in ('0', '-1', '4.9', 'nan', 'inf', 'hour')
        ] + [['--sources', value] for value in ('', 'arp,', 'netstat')]
        for args in invalid:
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                cli.main(['watch', '--state-dir', str(self.directory), *args])
            self.assertEqual(raised.exception.code, 2)
        self.assertFalse(self.state.exists())

    def test_listener_changes_match_protocol_address_port_and_ignore_owner_churn(self):
        with patch.object(hostwatch, 'command') as command:
            command.return_value = TCP + UDP + LOOPBACK
            first = self.run_once('listeners')
            self.assertEqual(first['collected'], {'listeners': 3})
            self.assertEqual(
                {(row['proto'], row['bind_addr'], row['port'], row['process']) for row in first['diff']['added_listeners']},
                {('tcp', '0.0.0.0', 8080, 'example'), ('udp', '[::]', 5353, None)},
            )
            command.return_value = TCP.replace(b'example', b'new-owner') + LOOPBACK
            second = self.run_once('listeners')
            self.assertEqual(second['diff']['added_listeners'], [])
            self.assertEqual(second['diff']['removed_listeners'], [
                {'proto': 'udp', 'bind_addr': '[::]', 'port': 5353, 'process': None},
            ])
            command.return_value += UDP
            [restored] = self.run_once('listeners')['diff']['added_listeners']
            self.assertEqual(restored['finding_id'],
                             next(item['finding_id'] for item in first['diff']['added_listeners'] if item['proto'] == 'udp'))

    def test_baseline_suppresses_known_neighbors_peers_and_exact_local_tcp(self):
        baseline = self.configure(tailscale_peers=['100.64.0.1'])
        baseline['macs'] = {'192.168.0.2': MAC}
        report.atomic_json(self.baseline, baseline)
        original = self.baseline.read_bytes()
        neighbor = dict(NEIGHBOR, ip='192.168.0.2')
        with (patch.dict(watch.COLLECTORS, arp=lambda: watch.Snapshot([NEIGHBOR, neighbor]),
                         tailscale=lambda: watch.Snapshot([{'peer_id': 'known', 'tailscale_ips': ['100.64.0.1']}])),
              patch.object(hostwatch, 'command', return_value=TCP.replace(b'0.0.0.0:8080', b'192.168.0.2:8080') + TCP)):
            initial = self.run_once('arp,tailscale,listeners')
            self.assertEqual(initial['collected'], {'arp': 1, 'tailscale': 1, 'listeners': 2})
            self.assertEqual(initial['diff']['added_neighbors'], [])
            self.assertEqual(initial['diff']['added_tailscale_peers'], [])
            self.assertEqual([x['bind_addr'] for x in initial['diff']['added_listeners']], ['0.0.0.0'])
            neighbor['mac'] = NEXT_MAC
            [change] = self.run_once('arp')['diff']['changed_mac']
            self.assertEqual((change['ip'], change['previous_mac'], change['mac']), (neighbor['ip'], MAC, NEXT_MAC))
            self.assertEqual(self.run_once('arp')['diff']['changed_mac'], [])
        self.assertEqual(self.baseline.read_bytes(), original)

    def test_mac_change_uses_previous_identity_without_baseline(self):
        with patch.dict(watch.COLLECTORS, arp=lambda: watch.Snapshot([NEIGHBOR])):
            self.run_once('arp')
        with patch.dict(watch.COLLECTORS, arp=lambda: watch.Snapshot([dict(NEIGHBOR, mac=NEXT_MAC)])):
            [change] = self.run_once('arp')['diff']['changed_mac']
            self.assertEqual((change['previous_mac'], change['mac']), (MAC, NEXT_MAC))
            self.assertEqual(self.run_once('arp')['diff']['changed_mac'], [])

    def test_ipv4_fallback_keeps_previous_ipv6_neighbor(self):
        snapshots = iter([watch.Snapshot([NEIGHBOR, NDP]), watch.Snapshot([NEIGHBOR], True),
                          watch.Snapshot([NEIGHBOR, NDP]), watch.Snapshot([NEIGHBOR])])
        with patch.dict(watch.COLLECTORS, arp=lambda: next(snapshots)):
            self.assertEqual(len(self.run_once('arp')['diff']['added_neighbors']), 2)
            self.assertEqual(self.run_once('arp')['diff']['removed_neighbors'], [])
            self.assertEqual(self.run_once('arp')['diff']['added_neighbors'], [])
            self.assertEqual(self.run_once('arp')['diff']['removed_neighbors'], [NDP])

    def test_tailscale_online_change_is_metadata_and_outage_is_not_removal(self):
        peer = {'peer_id': 'one', 'hostname': 'peer.example.test', 'online': True, 'tailscale_ips': ['100.64.0.1']}
        snapshots = iter([watch.Snapshot([peer]), None, watch.Snapshot([dict(peer, online=False)]), watch.Snapshot([])])
        with patch.dict(watch.COLLECTORS, tailscale=lambda: next(snapshots)):
            self.assertEqual(self.run_once('tailscale')['diff']['added_tailscale_peers'][0]['peer_id'], 'one')
            unavailable = self.run_once('tailscale')
            self.assertEqual(unavailable['collected'], {'tailscale': None})
            self.assertEqual(unavailable['diff']['removed_tailscale_peers'], [])
            self.assertEqual(self.run_once('tailscale')['diff']['added_tailscale_peers'], [])
            self.assertEqual(self.run_once('tailscale')['diff']['removed_tailscale_peers'], [dict(peer, online=False)])

    def test_per_destination_dedup_retry_and_reappearance_with_metadata_only(self):
        self.configure(ntfy={'server': 'https://ntfy.sh', 'topic': 'synthetic-topic-0123456789'},
                       alerts=[{'kind': 'webhook', 'url': 'https://example.test/alerts'}])
        accepted = {'status': 'accepted'}
        with (patch.object(hostwatch, 'command', return_value=UDP) as command,
              patch.object(notify, 'send', side_effect=[{'status': 'failed'}, accepted, accepted]) as ntfy,
              patch.object(sinks, 'post', return_value=accepted) as webhook):
            self.assertEqual(self.run_once('listeners')['notification'], 'disabled')
            ntfy.assert_not_called()
            webhook.assert_not_called()
            self.assertEqual(self.run_once('listeners', '--notify')['notification'], 'failed')
            self.assertEqual(self.run_once('listeners', '--notify')['notification'], 'accepted')
            self.assertEqual(self.run_once('listeners', '--notify')['notification'], 'quiet')
            self.assertEqual((ntfy.call_count, webhook.call_count), (2, 1))
            self.assertEqual(ntfy.call_args.args[0], ['New listening endpoint (x1)'])
            body = webhook.call_args.args[1]
            self.assertEqual(body['alerts'], [{'events': ['added_listeners'], 'count': 1}])
            self.assertNotIn('5353', json.dumps(body))
            command.side_effect = FileNotFoundError()
            self.assertEqual(self.run_once('listeners', '--notify')['notification'], 'quiet')
            command.side_effect = None
            self.assertEqual(self.run_once('listeners', '--notify')['notification'], 'quiet')
            command.return_value = b''
            self.run_once('listeners', '--notify')
            command.return_value = UDP
            self.assertEqual(self.run_once('listeners', '--notify')['notification'], 'accepted')
            self.assertEqual((ntfy.call_count, webhook.call_count), (3, 2))

    def test_existing_approve_command_suppresses_watch_id_after_reappearance(self):
        scan_dir = self.directory / 'scan'
        scan_dir.mkdir()
        self.baseline = scan_dir / 'baseline.json'
        baseline = self.configure(output_dir=str(scan_dir),
                                  alerts=[{'kind': 'webhook', 'url': 'https://example.test/alerts'}])
        report.atomic_json(self.baseline, baseline)
        with (patch.object(hostwatch, 'command', return_value=UDP) as command,
              patch.object(sinks, 'post', return_value={'status': 'accepted'}) as send):
            [item] = self.run_once('listeners', '--notify')['diff']['added_listeners']
            approve = ['approve', item['finding_id'], '--reason', 'Expected test service',
                       '--state-dir', str(self.directory), '--json']
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(cli.main(approve), 0)
            self.assertEqual(json.loads(output.getvalue())['approval']['reason'], 'Expected test service')
            command.return_value = b''
            self.run_once('listeners', '--notify')
            command.return_value = UDP
            self.assertEqual(self.run_once('listeners', '--notify')['diff']['added_listeners'], [])
            send.assert_called_once()
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(approve), 1)
        saved = report.load_json(self.baseline)
        self.assertEqual(saved['hosts'], baseline['hosts'])
        self.assertEqual(saved['approvals'][0]['finding']['fingerprint'], item['finding_id'])

    def test_atomic_replace_failure_keeps_previous_state_and_removes_temp(self):
        with patch.dict(watch.COLLECTORS, arp=lambda: watch.Snapshot([NEIGHBOR])):
            self.run_once('arp')
        original = self.state.read_bytes()
        with (patch.dict(watch.COLLECTORS, arp=lambda: watch.Snapshot([])),
              patch.object(report.os, 'replace', side_effect=OSError('test failed replace')),
              redirect_stderr(io.StringIO())):
            self.assertEqual(cli.main(['watch', '--once', '--sources', 'arp', '--state-dir', str(self.directory)]), 2)
        self.assertEqual(self.state.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), ['.watch.lock', 'watch-state.json'])

    def test_loop_retries_a_busy_lock_on_the_next_tick(self):
        def collect():
            os.kill(os.getpid(), signal.SIGTERM)
            return watch.Snapshot([NEIGHBOR])

        args = ['watch', '--sources', 'arp', '--interval', '5', '--json', '--state-dir', str(self.directory)]
        with ExitStack() as held, redirect_stderr(io.StringIO()) as errors, redirect_stdout(io.StringIO()) as output:
            held.enter_context(watch.state_lock(self.directory))
            with (patch.dict(watch.COLLECTORS, arp=collect),
                  patch.object(cli.time, 'monotonic', side_effect=[0, 0, 5]),
                  patch.object(cli.time, 'sleep', side_effect=lambda _: held.close())):
                self.assertEqual(cli.main(args), 0, errors.getvalue())
        self.assertIn('Watch pass skipped. Another watch pass is active', errors.getvalue())
        self.assertEqual(json.loads(output.getvalue())['collected'], {'arp': 1})
        self.assertTrue(self.state.is_file())

    def test_once_exits_two_when_watch_lock_is_busy(self):
        args = ['watch', '--once', '--sources', 'arp', '--json', '--state-dir', str(self.directory)]
        with watch.state_lock(self.directory), redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(cli.main(args), 2)
        self.assertIn('Another watch pass is active', errors.getvalue())
        self.assertFalse(self.state.exists())

    def test_loop_exits_two_on_corrupt_state(self):
        args = ['watch', '--sources', 'arp', '--json', '--state-dir', str(self.directory)]
        self.state.write_text('{broken', encoding='utf-8')
        with (redirect_stderr(io.StringIO()) as errors, redirect_stdout(io.StringIO()) as output,
              patch.object(cli.time, 'sleep', side_effect=AssertionError('corrupt state was retried'))):
            self.assertEqual(cli.main(args), 2)
        self.assertIn('JSONDecodeError', errors.getvalue())
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(self.state.read_text(encoding='utf-8'), '{broken')

    def test_signal_stops_loop_with_flushed_json_and_complete_state(self):
        child = """
from unittest.mock import patch
import sys
from coldguardian import cli, watch, wizard
from pathlib import Path

with (patch.dict(watch.COLLECTORS, listeners=lambda: watch.Snapshot([])),
      patch.object(wizard, 'setup_config', return_value=Path(sys.argv[1]) / 'absent.json')):
    sys.exit(cli.main(['watch', '--json', '--interval', '60', '--sources', 'listeners', '--state-dir', sys.argv[1]]))
"""
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(sig=sig), subprocess.Popen(
                [sys.executable, '-c', child, str(self.directory)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
            ) as command:
                try:
                    self.assertTrue(select.select([command.stdout], [], [], 5)[0])
                    first = json.loads(command.stdout.readline())
                    self.assertEqual(first['collected'], {'listeners': 0})
                    command.send_signal(sig)
                    stdout, stderr = command.communicate(timeout=3)
                    self.assertEqual((command.returncode, stdout, stderr), (0, b'', b''))
                    self.assertEqual(report.load_json(self.state)['schema_version'], 1)
                finally:
                    if command.poll() is None:
                        command.kill()
                        command.communicate()
