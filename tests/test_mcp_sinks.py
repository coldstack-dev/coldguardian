import contextlib
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, PropertyMock, patch
from urllib.parse import urlunsplit

from coldguardian import cli, endpoints, mcp, notify, report, sinks
from test_model import DNS_HIT, SCAN_HOST, scan_settings, stub


SLACK = 'https://hooks.slack.com/services/T0000/B0000/synthetic-secret-token'
DISCORD = 'https://discord.com/api/webhooks/123/synthetic-secret-token'
WEBHOOK = 'https://alerts.example.com/hook/synthetic-secret-token'
SECRET = 'synthetic-secret-token'


def public_dns(*_args, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]


@contextlib.contextmanager
def raw_server(reply, drip=None):
    listener = socket.create_server(('127.0.0.1', 0))
    received, closed = [], threading.Event()

    def serve():
        connection, _ = listener.accept()
        with connection:
            data = b''
            while b'\r\n\r\n' not in data:
                data += connection.recv(65536)
            head, _, body = data.partition(b'\r\n\r\n')
            length = int(next((line.split(b':')[1] for line in head.split(b'\r\n')
                               if line.lower().startswith(b'content-length:')), b'0'))
            while len(body) < length:
                body += connection.recv(65536)
            received.append((head.decode(), body))
            try:
                for byte in reply:
                    connection.sendall(bytes([byte]))
                    if drip:
                        time.sleep(drip)
            except OSError:
                closed.set()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], received, closed
    finally:
        listener.close()


class ScanFixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / 'config.json'
        self.settings = scan_settings(self.root, level='high')
        report.atomic_json(self.root / 'baseline.json', {
            'fingerprint': cli.config(self.settings)['_fingerprint'], 'hosts': {SCAN_HOST: [22]},
        })
        report.atomic_json(self.root / 'state.json', {'notification': {'digest_day': time.strftime('%Y-%m-%d')}})

    def main(self, *args):
        report.atomic_json(self.config, self.settings)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = cli.main([*args, '--config', str(self.config), '--json'])
        return code, json.loads(output.getvalue())

    def scan(self, ports=(22, 23), logs=(DNS_HIT,)):
        with (
            patch.object(cli, 'scan', return_value=({SCAN_HOST: list(ports)}, [])),
            patch.object(cli, 'collect', return_value=({}, list(logs))),
            patch.object(cli, 'lan_macs', return_value={}),
            patch.object(cli.wizard, 'observed_peers', return_value=[]),
        ):
            return self.main('scan')


class SinkValidationTests(unittest.TestCase):
    def test_mapped_ipv4_is_judged_by_the_embedded_address(self):
        with patch.object(ipaddress.IPv6Address, 'is_global', new_callable=PropertyMock, return_value=True):
            for address in ('::ffff:100.64.1.1', '::ffff:10.0.0.8', '::ffff:127.0.0.1', 'fec0::1'):
                with self.subTest(address=address):
                    self.assertFalse(endpoints.public_ip(address))
                    self.assertFalse(sinks.safe([address], False))
                    with self.assertRaises(ValueError):
                        endpoints.validate_sink({'kind': 'webhook', 'url': f'https://[{address}]/hook'})
            self.assertTrue(endpoints.public_ip('::ffff:93.184.216.34'))

    def test_rejects_unsafe_urls_without_echoing_them(self):
        bad = [
            ('webhook', 'http://alerts.example.com/hook'),
            ('webhook', 'ftp://alerts.example.com/hook'),
            ('webhook', 'file:///etc/passwd'),
            ('webhook', 'https://127.0.0.1/hook'),
            ('webhook', 'https://10.1.2.3/hook'),
            ('webhook', 'https://192.168.1.10/hook'),
            ('webhook', 'https://169.254.169.254/latest/meta-data'),
            ('webhook', 'https://[::ffff:100.64.1.1]/hook'),
            ('webhook', 'https://[::ffff:10.0.0.8]/hook'),
            ('webhook', 'https://[fec0::1]/hook'),
            ('webhook', 'https://[::1]/hook'),
            ('webhook', 'https://[fd00::1]/hook'),
            ('webhook', 'https://localhost/hook'),
            ('webhook', 'https://api.localhost/hook'),
            ('webhook', urlunsplit(('https', '@'.join((':'.join(('user', 'pass')), 'alerts.example.com')), '/hook', '', ''))),
            ('webhook', 'https://alerts.example.com/hook#' + SECRET),
            ('webhook', 'https://alerts.example.com/ho ok'),
            ('webhook', 'https://alerts.example.com:0/hook'),
            ('webhook', 'https:///hook'),
            ('slack', 'https://hooks.slack.com.evil.example/services/x'),
            ('slack', 'https://hooks.slack.com/api/x'),
            ('slack', 'https://hooks.slack.com:8443/services/x'),
            ('discord', 'https://discord.com/webhooks/1/' + SECRET),
            ('discord', 'https://evil.example/api/webhooks/1/x'),
        ]
        for kind, url in bad:
            with self.subTest(url=url), self.assertRaises(ValueError) as caught:
                endpoints.validate_sink({'kind': kind, 'url': url})
            self.assertNotIn(SECRET, str(caught.exception))
            self.assertNotIn(url, str(caught.exception))

    def test_rejects_bad_shapes(self):
        for sink in [None, [], {'kind': 'ntfy', 'url': WEBHOOK}, {'kind': 'webhook'},
                     {'kind': 'webhook', 'url': WEBHOOK, 'token': 'x'},
                     {'kind': 'webhook', 'url': WEBHOOK, 'allow_private_http': 'yes'},
                     {'kind': 'slack', 'url': SLACK, 'allow_private_http': True}]:
            with self.subTest(sink=sink), self.assertRaises(ValueError):
                endpoints.validate_sink(sink)
        with self.assertRaises(ValueError):
            endpoints.validate_sinks({'kind': 'webhook', 'url': WEBHOOK})
        with self.assertRaises(ValueError):
            endpoints.validate_sinks([{'kind': 'webhook', 'url': WEBHOOK}] * 2)

    def test_accepts_official_and_private_opt_in(self):
        for kind, url in (('slack', SLACK), ('discord', DISCORD), ('discord', DISCORD.replace('discord.com', 'discordapp.com')),
                          ('webhook', WEBHOOK), ('webhook', 'https://93.184.216.34:8443/hook?team=1')):
            self.assertEqual(endpoints.validate_sink({'kind': kind, 'url': url}), {'kind': kind, 'url': url})
        local = {'kind': 'webhook', 'url': 'http://192.168.1.5:8123/api/webhook/x', 'allow_private_http': True}
        self.assertEqual(endpoints.validate_sink(local), local)

    def test_alerts_are_opt_in_and_keep_the_baseline_fingerprint(self):
        settings = scan_settings('/var/lib/coldguardian')
        plain = cli.config(settings)
        self.assertNotIn('alerts', plain)
        with_sinks = cli.config(dict(settings, alerts=[{'kind': 'slack', 'url': SLACK}]))
        self.assertEqual(with_sinks['_fingerprint'], plain['_fingerprint'])
        with self.assertRaises(ValueError):
            cli.config(dict(settings, alerts=[{'kind': 'webhook', 'url': 'http://10.0.0.1/x'}]))


class SinkDeliveryTests(unittest.TestCase):
    FINDINGS = [
        {'category': 'scan_summary', 'host_count': 1},
        {'category': 'new_device', 'ip': '192.168.247.9', 'host': 'printer', 'banner': 'password=' + SECRET},
        {'category': 'new_ports', 'ip': '192.168.247.9', 'ports': [23], 'http_title': SECRET},
        {'category': 'dns_feed_match', 'count': 3, 'client_ip': '192.168.247.4', 'domain': SECRET + '.example'},
    ]

    def deliver(self, state, findings=None, now=1_000_000, sink_list=None):
        with patch.object(sinks, 'post', return_value={'status': 'accepted'}) as post:
            outcome = sinks.deliver(state, findings or self.FINDINGS, sink_list or [{'kind': 'webhook', 'url': WEBHOOK}],
                                    now, level='high', stamp='20261128T000000.000000Z')
        return outcome, post

    def test_payload_is_metadata_only(self):
        state = {}
        for kind, url in (('webhook', WEBHOOK), ('slack', SLACK), ('discord', DISCORD)):
            outcome, post = self.deliver({}, sink_list=[{'kind': kind, 'url': url}])
            self.assertEqual(outcome, {'status': 'accepted'})
            [(sink, body)] = [call.args for call in post.call_args_list]
            text = json.dumps(body)
            for leaked in (SECRET, '192.168.', 'printer', 'password', url):
                self.assertNotIn(leaked, text)
            self.assertIn('20261128T000000.000000Z:E2', text)
        _, post = self.deliver(state)
        body = post.call_args.args[1]
        self.assertEqual(set(body), {'source', 'schema_version', 'mode', 'title', 'text', 'alerts'})
        self.assertEqual({tuple(a['events']) for a in body['alerts']},
                         {('new_device',), ('new_ports',), ('dns_feed_match',)})
        self.assertEqual(sinks.payload('discord', 'alert', [])['allowed_mentions'], {'parse': []})

    def test_dedupes_and_rate_limits_without_losing_alerts(self):
        state = {}
        self.deliver(state)
        self.assertNotIn(WEBHOOK, json.dumps(state))
        outcome, post = self.deliver(state, now=1_000_010)
        post.assert_not_called()
        self.assertEqual(outcome, {'status': 'quiet'})
        newer = self.FINDINGS + [{'category': 'login_burst', 'count': 6, 'client_ip': '192.168.247.5'}]
        _, post = self.deliver(state, newer, now=1_000_020)
        post.assert_not_called()
        _, post = self.deliver(state, newer, now=1_000_100)
        [alert] = post.call_args.args[1]['alerts']
        self.assertEqual(alert['events'], ['login_burst'])

    def test_failed_delivery_is_retried_and_never_raises(self):
        state = {}
        with patch.object(sinks, 'post', return_value={'status': 'failed', 'error_type': 'TransportError'}):
            outcome = sinks.deliver(state, self.FINDINGS, [{'kind': 'webhook', 'url': WEBHOOK}], 1_000_000, level='high')
        self.assertEqual(outcome['status'], 'failed')
        _, post = self.deliver(state, now=1_000_001)
        post.assert_called_once()
        self.assertEqual(sinks.deliver({}, self.FINDINGS, None), {'status': 'disabled'})

    def test_post_refuses_private_resolution_before_connecting(self):
        sink = {'kind': 'webhook', 'url': WEBHOOK}
        for address in ('127.0.0.1', '10.0.0.8', '169.254.169.254', '::1', '::ffff:10.0.0.8', '::ffff:100.64.1.1', '100.64.1.1', 'fec0::1', 'fec0:1::8'):
            resolved = [(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, 443))]
            with (self.subTest(address=address), patch('socket.getaddrinfo', return_value=resolved),
                  patch('socket.create_connection', side_effect=AssertionError('connected'))):
                self.assertEqual(sinks.post(sink, {}), {'status': 'failed', 'error_type': 'UnsafeDestination'})
        mixed = public_dns() + [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.0.0.8', 443))]
        with patch('socket.getaddrinfo', return_value=mixed), patch('socket.create_connection', side_effect=AssertionError):
            self.assertEqual(sinks.post(sink, {})['error_type'], 'UnsafeDestination')
        with patch('socket.getaddrinfo', side_effect=socket.gaierror):
            self.assertEqual(sinks.post(sink, {})['error_type'], 'UnsafeDestination')
        with patch('socket.getaddrinfo', public_dns), patch('socket.create_connection', side_effect=TimeoutError) as connect:
            self.assertEqual(sinks.post(sink, {}), {'status': 'failed', 'error_type': 'TimeoutError'})
        [(address, timeout)] = [call.args for call in connect.call_args_list]
        self.assertEqual(address, ('93.184.216.34', 443))
        self.assertTrue(0 < timeout <= sinks.DEADLINE)
        with patch('socket.getaddrinfo', public_dns), patch('socket.create_connection', side_effect=OSError) as connect:
            self.assertEqual(sinks.post(sink, {}), {'status': 'failed', 'error_type': 'TransportError'})

    def test_https_connects_to_the_validated_address_with_original_sni(self):
        connection = sinks.PinnedHTTPSConnection('alerts.example.com', 443, '93.184.216.34', time.monotonic() + 5)
        connection._context = MagicMock()
        tls, visible_during_handshake = connection._context.wrap_socket.return_value, []
        tls.do_handshake.side_effect = lambda: visible_during_handshake.append(connection.sock)
        with patch('socket.create_connection') as connect:
            connection.connect()
        self.assertEqual(connect.call_args.args[0], ('93.184.216.34', 443))
        connection._context.wrap_socket.assert_called_once_with(connect.return_value, server_hostname='alerts.example.com',
                                                                do_handshake_on_connect=False)
        self.assertEqual(visible_during_handshake, [tls])
        self.assertIs(connection.sock, tls)

    def test_deadline_interrupts_a_stalled_tls_handshake(self):
        listener = socket.create_server(('127.0.0.1', 0))
        closed = threading.Event()

        def stall():
            connection, _ = listener.accept()
            with connection:
                connection.recv(65536)
                try:
                    connection.sendall(b'\x16\x03\x03\x40\x00')
                    for _ in range(400):
                        connection.sendall(b'\x00')
                        time.sleep(0.02)
                except OSError:
                    closed.set()

        threading.Thread(target=stall, daemon=True).start()
        port = listener.getsockname()[1]
        sink = {'kind': 'webhook', 'url': f'https://127.0.0.1:{port}/hook', 'allow_private_http': True}
        outcome = []
        try:
            with patch.object(sinks, 'DEADLINE', 0.3):
                worker = threading.Thread(target=lambda: outcome.append(sinks.post(sink, {})), daemon=True)
                worker.start()
                worker.join(2)
        finally:
            listener.close()
        self.assertEqual(outcome, [{'status': 'failed', 'error_type': 'TimeoutError'}])
        self.assertTrue(closed.wait(1))

    def test_tls_setup_failure_is_a_non_fatal_transport_error(self):
        findings = [{'category': 'new_device', 'ip': '192.168.247.10'}]
        with (tempfile.TemporaryDirectory() as root,
              patch.dict(os.environ, {'SSLKEYLOGFILE': str(Path(root) / 'missing' / 'keys.log')}),
              patch('socket.getaddrinfo', public_dns), patch('socket.create_connection') as connect):
            self.assertEqual(sinks.deliver({}, findings, [{'kind': 'webhook', 'url': WEBHOOK}], 1_000_000, level='high'),
                             {'status': 'failed', 'error_type': 'TransportError'})
        connect.assert_not_called()
        with (patch.object(sinks, 'PinnedHTTPSConnection', side_effect=ssl.SSLError),
              patch('socket.getaddrinfo', public_dns)):
            self.assertEqual(sinks.post({'kind': 'webhook', 'url': WEBHOOK}, {}), {'status': 'failed', 'error_type': 'TransportError'})

    def test_thread_start_failures_release_the_lookup_and_stay_non_fatal(self):
        sink_list = [{'kind': 'webhook', 'url': WEBHOOK}]
        findings = [{'category': 'new_device', 'ip': '192.168.247.10'}]
        with (patch.object(sinks, 'LOOKUPS', threading.BoundedSemaphore(1)),
              patch.object(threading.Thread, 'start', side_effect=RuntimeError('no threads'))):
            for _ in range(3):
                self.assertEqual(sinks.deliver({}, findings, sink_list, 1_000_000, level='high'),
                                 {'status': 'failed', 'error_type': 'TransportError'})
            self.assertTrue(sinks.LOOKUPS.acquire(blocking=False))
        with (patch('socket.getaddrinfo', public_dns), patch('socket.create_connection') as connect,
              patch.object(threading.Timer, 'start', side_effect=RuntimeError('no threads'))):
            self.assertEqual(sinks.post(sink_list[0], {}), {'status': 'failed', 'error_type': 'TransportError'})
        connect.assert_not_called()

    def test_http_uses_the_pinned_address_and_original_host_header(self):
        lookups, real = [], socket.getaddrinfo

        def resolve(host, port, *args, **kwargs):
            lookups.append(host)
            return real('127.0.0.1' if host == 'sink.invalid' else host, port, *args, **kwargs)

        with raw_server(b'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n') as (port, received, _):
            sink = {'kind': 'webhook', 'url': f'http://sink.invalid:{port}/hook?team=1', 'allow_private_http': True}
            with patch('socket.getaddrinfo', side_effect=resolve):
                self.assertEqual(sinks.post(sink, {'mode': 'test'}), {'status': 'accepted'})
        [(head, body)] = received
        self.assertEqual(lookups, ['sink.invalid', '127.0.0.1'])
        self.assertTrue(head.startswith('POST /hook?team=1 HTTP/1.1'))
        self.assertIn(f'Host: sink.invalid:{port}', head)
        self.assertEqual(json.loads(body), {'mode': 'test'})

    def test_total_deadline_covers_dns_and_slow_responses(self):
        sink = {'kind': 'webhook', 'url': WEBHOOK}

        done = threading.Event()

        def slow_dns(*_args, **_kwargs):
            time.sleep(0.5)
            done.set()
            return public_dns()

        with (patch.object(sinks, 'DEADLINE', 0.2), patch('socket.getaddrinfo', side_effect=slow_dns),
              patch('socket.create_connection') as connect):
            start = time.monotonic()
            self.assertEqual(sinks.post(sink, {}), {'status': 'failed', 'error_type': 'TimeoutError'})
            self.assertLess(time.monotonic() - start, 0.45)
            self.assertTrue(done.wait(2))
            time.sleep(0.05)
        connect.assert_not_called()
        with raw_server(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', drip=0.05) as (port, _, closed):
            sink = {'kind': 'webhook', 'url': f'http://127.0.0.1:{port}/hook', 'allow_private_http': True}
            with patch.object(sinks, 'DEADLINE', 0.4):
                start = time.monotonic()
                self.assertEqual(sinks.post(sink, {}), {'status': 'failed', 'error_type': 'TimeoutError'})
                self.assertLess(time.monotonic() - start, 0.8)
            self.assertTrue(closed.wait(1))

    def test_outstanding_lookups_are_bounded(self):
        sink = {'kind': 'webhook', 'url': WEBHOOK}
        release, started = threading.Event(), []

        def stuck(*_args, **_kwargs):
            started.append(1)
            release.wait(5)
            return public_dns()

        with (patch.object(sinks, 'LOOKUPS', threading.BoundedSemaphore(4)), patch.object(sinks, 'DEADLINE', 0.05),
              patch('socket.getaddrinfo', side_effect=stuck), patch('socket.create_connection') as connect):
            outcomes = [sinks.post(sink, {})['error_type'] for _ in range(6)]
            self.assertEqual(len(started), 4)
            release.set()
            time.sleep(0.1)
            self.assertTrue(all(sinks.LOOKUPS.acquire(blocking=False) for _ in range(4)))
        self.assertEqual(outcomes, ['TimeoutError'] * 6)
        connect.assert_not_called()

    def test_sent_keys_live_for_their_full_ttl(self):
        many = [{'category': 'new_device', 'ip': f'192.168.247.{n}'} for n in range(10, 211)]
        long_key = 'risky_service:' + 'x' * 400
        [sink_key] = {sinks.sink_id({'kind': 'webhook', 'url': WEBHOOK})}
        state = {'alert_sinks': {sink_key: {'sent': {long_key: 1_000_000}}}}
        posts = 0
        for scan in range(6):
            _, post = self.deliver(state, many, now=1_000_000 + scan * sinks.MIN_INTERVAL)
            posts += post.call_count
        self.assertEqual(posts, 5)
        sent = state['alert_sinks'][sink_key]['sent']
        self.assertEqual(len(sent), 202)
        self.assertIn(long_key, sent)
        _, post = self.deliver(state, many, now=1_000_000 + notify.PAGED_TTL)
        post.assert_called_once()
        self.assertNotIn(long_key, state['alert_sinks'][sink_key]['sent'])

    def test_marks_only_transmitted_alerts_as_sent(self):
        for kind, url, size, total in (('slack', SLACK, 8, 12), ('discord', DISCORD, 8, 12), ('webhook', WEBHOOK, 50, 60)):
            many = [{'category': 'new_device', 'ip': f'192.168.247.{n}'} for n in range(10, 10 + total)]
            sink_list = [{'kind': kind, 'url': url}]
            state = {}
            _, post = self.deliver(state, many, sink_list=sink_list)
            first = json.dumps(post.call_args.args[1])
            self.assertEqual(first.count('new_device'), size * (2 if kind == 'webhook' else 1))
            self.assertIn(f'+{total - size} more in the local report.', first)
            [entry] = state['alert_sinks'].values()
            self.assertEqual(len(entry['sent']), size)
            _, post = self.deliver(state, many, now=1_000_000 + sinks.MIN_INTERVAL, sink_list=sink_list)
            second = json.dumps(post.call_args.args[1])
            self.assertNotIn('more in the local report', second)
            self.assertEqual(second.count('new_device'), (total - size) * (2 if kind == 'webhook' else 1))
            [entry] = state['alert_sinks'].values()
            self.assertEqual(len(entry['sent']), total)

    def test_private_opt_in_posts_json_and_does_not_follow_redirects(self):
        with stub(b'{}') as (url, requests):
            sink = {'kind': 'webhook', 'url': url + '/hook', 'allow_private_http': True}
            self.assertEqual(sinks.post(sink, {'mode': 'test'}), {'status': 'accepted'})
            self.assertEqual(requests, [('/hook', {'mode': 'test'})])
        with stub(b'', status=302, headers={'Location': 'http://169.254.169.254/'}) as (url, requests):
            sink = {'kind': 'webhook', 'url': url + '/hook', 'allow_private_http': True}
            self.assertEqual(sinks.post(sink, {}), {'status': 'failed', 'error_type': 'HTTPError'})
            self.assertEqual(len(requests), 1)


class SinkCommandTests(ScanFixture):
    def test_notify_dry_run_prints_redacted_payloads_and_sends_nothing(self):
        self.settings['alerts'] = [{'kind': 'slack', 'url': SLACK}, {'kind': 'webhook', 'url': WEBHOOK}]
        with patch.object(sinks, 'post', side_effect=AssertionError('sent')):
            code, result = self.main('notify', '--test', '--dry-run')
        self.assertEqual((code, result['status']), (0, 'ok'))
        self.assertEqual([(r['kind'], r['host'], r['status']) for r in result['sinks']],
                         [('slack', 'hooks.slack.com', 'dry_run'), ('webhook', 'alerts.example.com', 'dry_run')])
        self.assertNotIn(SECRET, json.dumps(result))

    def test_notify_reports_failures_and_disabled(self):
        self.settings['alerts'] = [{'kind': 'discord', 'url': DISCORD}]
        with patch.object(sinks, 'post', return_value={'status': 'failed', 'error_type': 'HTTPError'}):
            code, result = self.main('notify', '--test')
        self.assertEqual((code, result['status'], result['sinks'][0]['error_type']), (2, 'failed', 'HTTPError'))
        self.assertNotIn(SECRET, json.dumps(result))
        del self.settings['alerts']
        self.assertEqual(self.main('notify', '--test')[1]['status'], 'disabled')
        self.settings['alerts'] = [{'kind': 'webhook', 'url': 'http://10.0.0.1/' + SECRET}]
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            code, result = self.main('notify', '--test')
        self.assertEqual(code, 2)
        self.assertNotIn(SECRET, errors.getvalue())

    def test_scan_survives_sink_failure_and_records_coverage(self):
        self.settings['alerts'] = [{'kind': 'webhook', 'url': WEBHOOK}]
        with (patch.object(sinks, 'post', return_value={'status': 'failed', 'error_type': 'TimeoutError'}) as post,
              patch.object(notify, 'send', return_value={'status': 'disabled'})):
            code, document = self.scan()
        post.assert_called_once()
        self.assertEqual(code, 1)
        self.assertIn('alert_sink_delivery', [f.get('component') for f in document['findings']])
        self.assertIn('Alert sink delivery failed', (self.root / 'latest.md').read_text())
        self.assertNotIn(SECRET, (self.root / 'state.json').read_text())
        with patch.object(sinks, 'post', return_value={'status': 'accepted'}) as post:
            self.scan()
        post.assert_called_once()


class McpTests(ScanFixture):
    def rpc(self, *messages, path=None):
        lines = b''.join(m if isinstance(m, bytes) else json.dumps(m).encode() + b'\n' for m in messages)
        output = io.BytesIO()
        report.atomic_json(self.config, self.settings)
        self.assertEqual(mcp.serve(str(self.config) if path is None else path, io.BytesIO(lines), output), 0)
        return [json.loads(line) for line in output.getvalue().decode().splitlines()]

    def call(self, name, arguments=None, ident=1):
        [response] = self.rpc({'jsonrpc': '2.0', 'id': ident, 'method': 'tools/call',
                               'params': {'name': name, **({} if arguments is None else {'arguments': arguments})}})
        return response

    def tool(self, name, arguments=None):
        result = self.call(name, arguments)['result']
        self.assertEqual(json.loads(result['content'][0]['text']), result['structuredContent'])
        return result['isError'], result['structuredContent']

    def tree(self):
        return {p: (p.read_bytes(), os.stat(p).st_mtime_ns) for p in sorted(self.root.rglob('*'))
                if p.is_file() and p != self.config}

    def test_handshake_and_tool_list_are_read_only(self):
        responses = self.rpc(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-03-26'}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            {'jsonrpc': '2.0', 'id': 'b', 'method': 'ping'},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
        )
        self.assertEqual([r['id'] for r in responses], [1, 'b', 2])
        self.assertEqual(responses[0]['result']['protocolVersion'], '2025-03-26')
        self.assertEqual(responses[1]['result'], {})
        tools = responses[2]['result']['tools']
        self.assertEqual({t['name'] for t in tools}, {
            'guardian_status', 'guardian_doctor', 'list_findings', 'explain_finding', 'check_link', 'list_reports', 'diff_reports',
            'guardian_sarif', 'guardian_gate',
        })
        for tool in tools:
            self.assertIs(tool['annotations']['readOnlyHint'], True)
            self.assertIs(tool['annotations']['destructiveHint'], False)
            self.assertIs(tool['inputSchema']['additionalProperties'], False)
        [unknown] = self.rpc({'jsonrpc': '2.0', 'id': 3, 'method': 'initialize', 'params': {'protocolVersion': '1999-01-01'}})
        self.assertEqual(unknown['result']['protocolVersion'], mcp.PROTOCOLS[0])

    def test_malformed_and_invalid_requests(self):
        responses = self.rpc(
            b'{not json\n', b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]\n', b'\n',
            {'jsonrpc': '1.0', 'id': 1, 'method': 'ping'},
            {'jsonrpc': '2.0', 'id': True, 'method': 'ping'},
            {'jsonrpc': '2.0', 'id': {'x': 1}, 'method': 'ping'},
            {'jsonrpc': '2.0', 'id': 4, 'method': 'ping', 'params': []},
            {'jsonrpc': '2.0', 'id': 5, 'method': 'resources/list'},
            {'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call', 'params': {'name': 'scan'}},
            {'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': 'approve', 'arguments': {}}},
            b'{"jsonrpc":"2.0","id":8,"method":"ping","pad":"' + b'x' * (mcp.MAX_REQUEST + 10) + b'"}\n',
            {'jsonrpc': '2.0', 'id': 9, 'method': 'ping'},
        )
        self.assertEqual([(r['id'], r['error']['code']) for r in responses[:-1]], [
            (None, -32700), (None, -32600), (1, -32600), (None, -32600), (None, -32600), (4, -32600),
            (5, -32601), (6, -32602), (7, -32602), (None, -32600),
        ])
        self.assertEqual(responses[-1], {'jsonrpc': '2.0', 'id': 9, 'result': {}})

    def test_argument_validation(self):
        bad = [
            ('list_findings', {'limit': 0}), ('list_findings', {'limit': mcp.MAX_FINDINGS + 1}),
            ('list_findings', {'limit': '5'}), ('list_findings', {'limit': True}),
            ('list_findings', {'include_observations': 'yes'}), ('list_findings', {'approve': True}),
            ('list_findings', []), ('explain_finding', {}), ('explain_finding', {'finding_id': '../state.json'}),
            ('explain_finding', {'finding_id': 'E0'}), ('explain_finding', {'finding_id': 'E1', 'reason': 'x'}),
            ('check_link', {'url': ''}), ('check_link', {'url': 'https://a.example/' + 'x' * 2048}),
            ('guardian_status', {'config': '/etc/passwd'}),
        ]
        for name, arguments in bad:
            with self.subTest(name=name, arguments=arguments):
                self.assertEqual(self.call(name, arguments)['error']['code'], -32602)

    def test_tools_read_saved_results_without_writing(self):
        code, scan = self.scan()
        self.assertEqual(code, 1)
        before = self.tree()
        failed, status = self.tool('guardian_status')
        self.assertFalse(failed)
        self.assertEqual(status['status'], 'ok')
        self.assertEqual(status['latest_scan']['status'], 'bad')
        failed, listed = self.tool('list_findings')
        self.assertFalse(failed)
        self.assertEqual([f['category'] for f in listed['findings']], ['new_ports', 'dns_feed_match'])
        self.assertTrue(all(f['finding_id'].startswith(listed['timestamp'].replace('-', '')[:8]) for f in listed['findings']))
        failed, everything = self.tool('list_findings', {'include_observations': True, 'limit': 1})
        self.assertEqual((everything['total'], everything['truncated'], len(everything['findings'])), (3, True, 1))
        finding_id = scan['findings'][1]['finding_id']
        failed, explained = self.tool('explain_finding', {'finding_id': finding_id})
        self.assertFalse(failed)
        self.assertEqual(explained['finding']['finding_id'], finding_id)
        self.assertEqual(explained['summary'], f'New open ports on {SCAN_HOST}: 23')
        failed, missing = self.tool('explain_finding', {'finding_id': 'E99'})
        self.assertTrue(failed)
        self.assertEqual(missing['error_type'], 'ValueError')
        failed, link = self.tool('check_link', {'url': 'https://example.com/'})
        self.assertEqual((link['status'], link['exit_code']), ('unknown', 2))
        self.assertEqual(self.tree(), before)

    def test_missing_config_fails_closed(self):
        failed, result = self.tool('list_findings')
        self.assertFalse(failed)
        self.assertEqual(result['status'], 'no_scan')
        [response] = self.rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                               'params': {'name': 'guardian_status', 'arguments': {}}}, path='')
        self.assertTrue(response['result']['isError'])

    def test_final_frame_is_capped_exactly(self):
        self.scan()
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'list_findings'}}
        output = io.BytesIO()
        report.atomic_json(self.config, self.settings)
        mcp.serve(str(self.config), io.BytesIO(json.dumps(request).encode() + b'\n'), output)
        size = len(output.getvalue())
        with patch.object(mcp, 'MAX_RESPONSE', size):
            [fits] = self.rpc(request)
        self.assertFalse(fits['result']['isError'])
        with patch.object(mcp, 'MAX_RESPONSE', size - 1):
            [capped] = self.rpc(request)
        self.assertEqual(capped['id'], 1)
        self.assertEqual(capped['result']['structuredContent'], {'status': 'failed', 'error_type': 'ResultTooLarge'})
        self.assertTrue(capped['result']['isError'])
        with patch.object(mcp, 'MAX_RESPONSE', 10):
            [tiny] = self.rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'})
        self.assertEqual(tiny['error']['code'], -32603)

    def test_request_line_limit_is_exact(self):
        def padded(ident, total):
            line = json.dumps({'jsonrpc': '2.0', 'id': ident, 'method': 'ping'}).encode()
            return line + b' ' * (total - len(line) - 1) + b'\n'

        responses = self.rpc(padded(1, mcp.MAX_REQUEST), padded(2, mcp.MAX_REQUEST + 1),
                             padded(3, mcp.MAX_REQUEST * 3), {'jsonrpc': '2.0', 'id': 4, 'method': 'ping'})
        self.assertEqual(responses, [
            {'jsonrpc': '2.0', 'id': 1, 'result': {}},
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Request too large'}},
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Request too large'}},
            {'jsonrpc': '2.0', 'id': 4, 'result': {}},
        ])

    def test_cli_entry_serves_stdio(self):
        report.atomic_json(self.config, self.settings)
        stdin = io.TextIOWrapper(io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'))
        stdout = io.TextIOWrapper(io.BytesIO(), encoding='utf-16')
        with patch('sys.stdin', stdin), patch('sys.stdout', stdout):
            self.assertEqual(cli.main(['mcp', '--config', str(self.config)]), 0)
        self.assertEqual(stdout.buffer.getvalue(), b'{"id": 1, "jsonrpc": "2.0", "result": {}}\n')


if __name__ == '__main__':
    unittest.main()
