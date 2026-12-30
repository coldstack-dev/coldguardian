import contextlib
import io
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from coldguardian import cli, doctor, feeds, mcp, report
from test_model import SCAN_HOST, scan_settings


REPO_ROOT = Path(__file__).resolve().parent.parent
STAMP_1 = '20261128T100000.000000Z'
WEBHOOK_CANARY = 'https://alerts.example.test/coldguardian/canary-hook-42'


def _write_executable(path, content):
    path.write_text(content, encoding='utf-8')
    path.chmod(0o755)


def _frame_bytes(obj):
    body = json.dumps(obj, separators=(',', ':')).encode('utf-8')
    return f'Content-Length: {len(body)}\r\n\r\n'.encode('ascii') + body


def _parse_framed_stream(data):
    messages = []
    pos = 0
    while pos < len(data):
        sep = data.find(b'\r\n\r\n', pos)
        if sep == -1:
            raise AssertionError(f'missing header separator in {data[pos:]!r}')
        head = data[pos:sep].decode('ascii')
        length = None
        for line in head.split('\r\n'):
            name, _, value = line.partition(':')
            if name.strip().lower() == 'content-length':
                length = int(value.strip())
        if length is None:
            raise AssertionError(f'missing Content-Length in {head!r}')
        start = sep + 4
        end = start + length
        if end > len(data):
            raise AssertionError(f'truncated body: expected {length} bytes, got {len(data) - start}')
        messages.append(json.loads(data[start:end].decode('utf-8')))
        pos = end
    return messages


def _read_one_framed(stream, timeout=5.0):
    try:
        fd = stream.fileno()
    except (AttributeError, io.UnsupportedOperation, OSError):
        fd = None

    def _read_line():
        if fd is None:
            return stream.readline()
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise AssertionError(f'timed out after {timeout}s waiting for framed response header')
            ch = os.read(fd, 1)
            if not ch:
                return bytes(buf)
            buf.extend(ch)
            if ch == b'\n':
                return bytes(buf)

    def _read_exact(count):
        if fd is None:
            out = b''
            while len(out) < count:
                chunk = stream.read(count - len(out))
                if not chunk:
                    break
                out += chunk
            return out
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while len(buf) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise AssertionError(f'timed out after {timeout}s waiting for framed response body')
            chunk = os.read(fd, count - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    headers = {}
    while True:
        line = _read_line()
        if not line:
            raise AssertionError('unexpected EOF reading framed response header')
        if line in (b'\r\n', b'\n'):
            break
        name, _, value = line.decode('ascii').partition(':')
        headers[name.strip().lower()] = value.strip()
    length = int(headers['content-length'])
    body = _read_exact(length)
    if len(body) < length:
        raise AssertionError('unexpected EOF reading framed response body')
    return json.loads(body.decode('utf-8'))


def _make_shim_dir(root, *, nmap_script=None, ip_script=None, ss_script=None, tailscale_script=None):
    bindir = root / 'shims'
    bindir.mkdir(exist_ok=True)
    if nmap_script is not None:
        _write_executable(bindir / 'nmap', nmap_script)
    if ip_script is not None:
        _write_executable(bindir / 'ip', ip_script)
    if ss_script is not None:
        _write_executable(bindir / 'ss', ss_script)
    if tailscale_script is not None:
        _write_executable(bindir / 'tailscale', tailscale_script)
    return bindir


DEFAULT_NMAP = '#!/bin/sh\nprintf "Nmap version 7.98 ( https://nmap.org )\\n"\n'
DEFAULT_IP = '#!/bin/sh\nprintf "ip utility, iproute2-6.19.0, libbpf 1.6.3\\n"\n'
DEFAULT_SS = '#!/bin/sh\nprintf "ss utility, iproute2-6.19.0\\n"\n'
DEFAULT_TS = '#!/bin/sh\nprintf "1.104.5\\n"\n'


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / 'home'
        self.home.mkdir(mode=0o700)
        self.out = self.root / 'state'
        self.out.mkdir(mode=0o700)
        self.config_path = self.root / 'config.json'
        self.settings = scan_settings(self.out, level='medium')
        self.settings['alerts'] = [{'kind': 'webhook', 'url': WEBHOOK_CANARY}]
        self.config_path.write_text(json.dumps(self.settings), encoding='utf-8')
        self.validated = cli.config(self.settings)
        report.atomic_json(self.out / 'baseline.json', {
            'fingerprint': self.validated['_fingerprint'],
            'hosts': {SCAN_HOST: [22]},
        })
        report.atomic_json(self.out / 'state.json', {
            'checkpoints': {},
            'report_timestamp': STAMP_1,
        })
        journal_row = {
            'timestamp': STAMP_1,
            'scanner_peak_rss_kib': 4096,
            'findings': [{
                'category': 'scan_summary',
                'host_count': 1,
                'network_complete': True,
                'log_sources': 0,
                'log_coverage_complete': True,
            }],
            'model_explanations': {},
            'evidence': [{'check': 'scan_summary', 'evidence_id': 'E1'}],
        }
        (self.out / 'alerts.jsonl').write_text(json.dumps(journal_row, sort_keys=True) + '\n', encoding='utf-8')
        (self.out / 'latest.md').write_text('# Coldguardian\n', encoding='utf-8')
        self.shims = _make_shim_dir(
            self.root,
            nmap_script=DEFAULT_NMAP,
            ip_script=DEFAULT_IP,
            ss_script=DEFAULT_SS,
            tailscale_script=None,
        )
        self.enterContext(patch('socket.socket', side_effect=AssertionError('doctor must not open sockets')))

    def _run_doctor_cli(self, *extra, path_env=None, home_env=None, expect_json=True):
        env = {'PATH': str(self.shims) if path_env is None else path_env,
               'HOME': str(self.home) if home_env is None else home_env}
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ['doctor', *extra, *(['--json'] if expect_json else [])]
        with patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(argv)
        out = stdout.getvalue()
        return code, (json.loads(out) if expect_json else out), stderr.getvalue()

    def test_doctor_help_documents_exit_codes(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as caught:
                cli.main(['doctor', '--help'])
        self.assertEqual(caught.exception.code, 0)
        help_text = stdout.getvalue()
        self.assertIn('--config', help_text)
        self.assertIn('--json', help_text)
        self.assertIn('Exit codes', help_text)

    def test_healthy_tools_and_valid_config_exit_zero_without_leaks(self):
        code, payload, stderr = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 0)
        self.assertEqual(stderr, '')
        self.assertEqual(payload['schema_version'], 1)
        self.assertEqual(payload['command'], 'doctor')
        self.assertIs(payload['ok'], True)
        self.assertEqual(payload['exit_code'], 0)
        self.assertEqual(payload['errors'], [])
        self.assertEqual(payload['warnings'], [])
        self.assertEqual(payload['tools']['python']['status'], 'available')
        self.assertEqual(payload['tools']['nmap'], {'required': True, 'status': 'available', 'version': '7.98'})
        self.assertEqual(payload['tools']['ip'], {'required': True, 'status': 'available', 'version': '6.19.0'})
        self.assertEqual(payload['tools']['ss'], {'required': False, 'status': 'available', 'version': '6.19.0'})
        self.assertEqual(payload['tools']['tailscale'], {'required': False, 'status': 'missing', 'version': None})
        self.assertEqual(payload['config']['status'], 'valid')
        self.assertEqual(payload['config']['level'], 'medium')
        self.assertIs(payload['config']['alerts_configured'], True)
        self.assertEqual(payload['state'], {
            'output_dir': 'present',
            'baseline': 'present',
            'state_file': 'present',
            'latest_report': 'present',
            'latest_report_id': STAMP_1,
            'feed_cache': 'not_configured',
        })
        serialized = json.dumps(payload, sort_keys=True)
        for forbidden in ('/home/', '/Users/', str(self.root), WEBHOOK_CANARY, 'canary-hook-42', SCAN_HOST):
            self.assertNotIn(forbidden, serialized)

        text_code, text_out, text_err = self._run_doctor_cli('--config', str(self.config_path), expect_json=False)
        self.assertEqual(text_code, 0)
        self.assertEqual(text_err, '')
        self.assertIn('Coldguardian doctor: OK (exit 0)', text_out)
        for forbidden in ('/home/', '/Users/', str(self.root), WEBHOOK_CANARY, 'canary-hook-42'):
            self.assertNotIn(forbidden, text_out)

    def test_missing_core_tools_exit_two_while_missing_optional_tools_stay_zero(self):
        only_core_dir = self.root / 'only_core'
        only_core_dir.mkdir(exist_ok=True)
        only_core = _make_shim_dir(only_core_dir, nmap_script=DEFAULT_NMAP, ip_script=DEFAULT_IP)
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path), path_env=str(only_core))
        self.assertEqual(code, 0)
        self.assertEqual(payload['tools']['ss']['status'], 'missing')
        self.assertEqual(payload['tools']['tailscale']['status'], 'missing')

        no_nmap_dir = self.root / 'no_nmap'
        no_nmap_dir.mkdir()
        no_nmap = _make_shim_dir(no_nmap_dir, ip_script=DEFAULT_IP)
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path), path_env=str(no_nmap))
        self.assertEqual(code, 2)
        self.assertIs(payload['ok'], False)
        self.assertEqual(payload['tools']['nmap']['status'], 'missing')
        self.assertTrue(any('nmap' in err for err in payload['errors']))

        no_ip_dir = self.root / 'no_ip'
        no_ip_dir.mkdir()
        no_ip = _make_shim_dir(no_ip_dir, nmap_script=DEFAULT_NMAP)
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path), path_env=str(no_ip))
        self.assertEqual(code, 2)
        self.assertIs(payload['ok'], False)
        self.assertEqual(payload['tools']['ip']['status'], 'missing')
        self.assertTrue(any('ip' in err for err in payload['errors']))

    def test_missing_invalid_and_symlink_refused_config_exit_two(self):
        missing_cfg = self.root / 'nonexistent.json'
        code, payload, _ = self._run_doctor_cli('--config', str(missing_cfg))
        self.assertEqual(code, 2)
        self.assertEqual(payload['config']['status'], 'missing')
        self.assertEqual(payload['state']['output_dir'], 'unchecked')

        bad_json = self.root / 'bad.json'
        bad_json.write_text('{not valid json', encoding='utf-8')
        code, payload, _ = self._run_doctor_cli('--config', str(bad_json))
        self.assertEqual(code, 2)
        self.assertEqual(payload['config']['status'], 'invalid')

        bad_schema = self.root / 'bad_schema.json'
        bad_schema.write_text(json.dumps({'lan_cidr': '8.8.8.0/24', 'hosts': {'a': '8.8.8.8'}}), encoding='utf-8')
        code, payload, _ = self._run_doctor_cli('--config', str(bad_schema))
        self.assertEqual(code, 2)
        self.assertEqual(payload['config']['status'], 'invalid')
        self.assertNotIn('8.8.8', json.dumps(payload))

        link_cfg = self.root / 'link_config.json'
        os.symlink(self.config_path, link_cfg)
        code, payload, _ = self._run_doctor_cli('--config', str(link_cfg))
        self.assertEqual(code, 2)
        self.assertEqual(payload['config']['status'], 'symlink_refused')

        real_dir = self.root / 'real_cfg_dir'
        real_dir.mkdir()
        (real_dir / 'config.json').write_text(json.dumps(self.settings), encoding='utf-8')
        link_dir = self.root / 'link_cfg_dir'
        os.symlink(real_dir, link_dir)
        code, payload, _ = self._run_doctor_cli('--config', str(link_dir / 'config.json'))
        self.assertEqual(code, 2)
        self.assertEqual(payload['config']['status'], 'symlink_refused')

    def test_corrupt_and_symlinked_baseline_state_and_reports(self):
        # Corrupt baseline
        (self.out / 'baseline.json').write_text('{broken', encoding='utf-8')
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 2)
        self.assertEqual(payload['state']['baseline'], 'corrupt')

        # Baseline fingerprint mismatch -> degraded exit 1
        report.atomic_json(self.out / 'baseline.json', {
            'fingerprint': '0' * 64,
            'hosts': {SCAN_HOST: [22]},
        })
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 1)
        self.assertIs(payload['ok'], False)
        self.assertEqual(payload['state']['baseline'], 'mismatch')
        self.assertEqual(payload['errors'], [])
        self.assertTrue(payload['warnings'])

        # Restore valid baseline, test corrupt journal
        report.atomic_json(self.out / 'baseline.json', {
            'fingerprint': self.validated['_fingerprint'],
            'hosts': {SCAN_HOST: [22]},
        })
        (self.out / 'alerts.jsonl').write_text('{"timestamp":"bad"}\n{"not":"valid"}\n', encoding='utf-8')
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 2)
        self.assertEqual(payload['state']['latest_report'], 'corrupt')

        # Symlinked alerts.jsonl -> symlink_refused
        other = self.root / 'other.jsonl'
        other.write_text('', encoding='utf-8')
        (self.out / 'alerts.jsonl').unlink()
        os.symlink(other, self.out / 'alerts.jsonl')
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 2)
        self.assertEqual(payload['state']['latest_report'], 'symlink_refused')

        # Symlinked output_dir -> symlink_refused
        link_out = self.root / 'link_state'
        os.symlink(self.out, link_out)
        self.settings['output_dir'] = str(link_out)
        self.config_path.write_text(json.dumps(self.settings), encoding='utf-8')
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 2)
        self.assertEqual(payload['state']['output_dir'], 'symlink_refused')

    def test_feed_cache_states(self):
        feed_cfg = {'url': 'https://feeds.example.test/week.csv'}
        self.settings['feed'] = feed_cfg
        self.config_path.write_text(json.dumps(self.settings), encoding='utf-8')
        source = feeds.source_id(feed_cfg)

        # Missing feed cache -> exit 1
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 1)
        self.assertEqual(payload['state']['feed_cache'], 'missing')

        # Fresh feed cache -> exit 0
        report.atomic_json(self.out / feeds.CACHE_NAME, {
            'source': source,
            'updated_at': int(time.time()),
            'links': ['https://bad.example/a'],
            'domains': ['bad.example'],
        })
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 0)
        self.assertEqual(payload['state']['feed_cache'], 'present')

        # Stale feed cache -> exit 1
        report.atomic_json(self.out / feeds.CACHE_NAME, {
            'source': source,
            'updated_at': int(time.time()) - feeds.MAX_AGE - 3600,
            'links': ['https://bad.example/a'],
            'domains': ['bad.example'],
        })
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 1)
        self.assertEqual(payload['state']['feed_cache'], 'stale')

        # Corrupt feed cache -> exit 1
        (self.out / feeds.CACHE_NAME).write_text('{corrupt', encoding='utf-8')
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 1)
        self.assertEqual(payload['state']['feed_cache'], 'corrupt')

        # Symlinked feed cache -> exit 2
        other = self.root / 'other-cache.json'
        other.write_text('{}', encoding='utf-8')
        (self.out / feeds.CACHE_NAME).unlink()
        os.symlink(other, self.out / feeds.CACHE_NAME)
        code, payload, _ = self._run_doctor_cli('--config', str(self.config_path))
        self.assertEqual(code, 2)
        self.assertEqual(payload['state']['feed_cache'], 'symlink_refused')

    def test_invalid_utf8_from_shimmed_tools_does_not_crash_or_leak(self):
        bad_utf8_root = self.root / 'utf8'
        bad_utf8_root.mkdir()
        shimmed = _make_shim_dir(
            bad_utf8_root,
            nmap_script=(
                '#!/bin/sh\n'
                'printf "Nmap version 7.95 \\377\\376 /home/example-user/bin/nmap\\n"\n'
            ),
            ip_script=(
                '#!/bin/sh\n'
                'printf "\\377\\376\\200\\201 /home/example-user/ip\\n"\n'
            ),
        )
        code, payload, stderr = self._run_doctor_cli('--config', str(self.config_path), path_env=str(shimmed))
        self.assertEqual(code, 0)
        self.assertEqual(stderr, '')
        self.assertEqual(payload['tools']['nmap'], {'required': True, 'status': 'available', 'version': '7.95'})
        self.assertEqual(payload['tools']['ip'], {'required': True, 'status': 'available', 'version': None})
        raw = json.dumps(payload)
        self.assertNotIn('/home/', raw)
        self.assertNotIn('\ufffd', raw)

    def test_zero_disk_writes_in_fresh_home_subprocess(self):
        fresh_home = self.root / 'fresh_home'
        fresh_home.mkdir(mode=0o700)
        env = dict(os.environ, HOME=str(fresh_home), PATH=f'{self.shims}:{os.environ.get("PATH", "")}')
        proc = subprocess.run(
            [sys.executable, '-m', 'coldguardian.cli', 'doctor', '--json'],
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stderr, b'')
        payload = json.loads(proc.stdout.decode('utf-8'))
        self.assertEqual(payload['schema_version'], 1)
        self.assertEqual(payload['config']['status'], 'missing')
        self.assertEqual(list(fresh_home.rglob('*')), [])
        self.assertNotIn('/home/', proc.stdout.decode('utf-8'))
        self.assertNotIn(str(fresh_home), proc.stdout.decode('utf-8'))

    def test_invalid_cli_args_exit_two(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as caught:
                cli.main(['doctor', '--quick'])
        self.assertEqual(caught.exception.code, 2)

    def test_relative_dot_config_path_allowed_and_dotdot_rejected(self):
        old_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            code, payload, _ = self._run_doctor_cli('--config', './config.json')
            self.assertEqual(code, 0)
            self.assertEqual(payload['config']['status'], 'valid')

            code, payload, _ = self._run_doctor_cli('--config', '../config.json')
            self.assertEqual(code, 2)
            self.assertEqual(payload['config']['status'], 'invalid')
        finally:
            os.chdir(old_cwd)

    def test_lone_surrogate_and_nul_output_dir_return_clean_json_without_traceback(self):
        for label, raw_output_dir in (
            ('lone_surrogate', '/var/lib/coldguardian/\\ud800'),
            ('nul_byte', '/tmp/bad\\u0000path'),
        ):
            with self.subTest(case=label):
                cfg = self.root / f'{label}_config.json'
                base = dict(self.settings)
                base['output_dir'] = '__PLACEHOLDER__'
                cfg.write_text(
                    json.dumps(base).replace('__PLACEHOLDER__', raw_output_dir),
                    encoding='utf-8',
                )
                env = dict(os.environ, HOME=str(self.home), PATH=f'{self.shims}:{os.environ.get("PATH", "")}')
                proc = subprocess.run(
                    [sys.executable, '-m', 'coldguardian.cli', 'doctor', '--json', '--config', str(cfg)],
                    cwd=str(REPO_ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stderr, b'')
                raw_out = proc.stdout.decode('utf-8')
                self.assertNotIn('/home/', raw_out)
                payload = json.loads(raw_out)
                self.assertEqual(payload['schema_version'], 1)
                self.assertIs(payload['ok'], False)
                self.assertEqual(payload['exit_code'], 2)
                self.assertEqual(payload['config']['status'], 'valid')
                self.assertEqual(payload['state']['output_dir'], 'corrupt')

                mcp_proc = subprocess.Popen(
                    [sys.executable, '-m', 'coldguardian.cli', 'mcp', '--config', str(cfg)],
                    cwd=str(REPO_ROOT),
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                wire = _frame_bytes({
                    'jsonrpc': '2.0',
                    'id': 1,
                    'method': 'tools/call',
                    'params': {'name': 'guardian_doctor', 'arguments': {}},
                })
                mcp_out, mcp_err = mcp_proc.communicate(wire, timeout=15)
                self.assertEqual(mcp_proc.returncode, 0)
                self.assertEqual(mcp_err, b'')
                self.assertNotIn(b'/home/', mcp_out)
                [reply] = _parse_framed_stream(mcp_out)
                self.assertFalse(reply['result']['isError'])
                self.assertEqual(reply['result']['structuredContent'], payload)


class McpHardeningAndDoctorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / 'home'
        self.home.mkdir(mode=0o700)
        self.out = self.root / 'state'
        self.out.mkdir(mode=0o700)
        self.config_path = self.root / 'config.json'
        self.settings = scan_settings(self.out, level='medium')
        self.config_path.write_text(json.dumps(self.settings), encoding='utf-8')
        self.shims = _make_shim_dir(
            self.root,
            nmap_script=DEFAULT_NMAP,
            ip_script=DEFAULT_IP,
            ss_script=DEFAULT_SS,
            tailscale_script=DEFAULT_TS,
        )

    def _spawn_mcp(self, *, config=None, path_env=None, home_env=None):
        cmd = [sys.executable, '-m', 'coldguardian.cli', 'mcp']
        if config is not None:
            cmd.extend(['--config', str(config)])
        env = dict(
            os.environ,
            HOME=str(self.home if home_env is None else home_env),
            PATH=str(self.shims if path_env is None else path_env),
        )
        return subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def test_guardian_doctor_tool_metadata_validation_and_parity(self):
        output = io.BytesIO()
        requests = b''.join(
            json.dumps(msg).encode('utf-8') + b'\n'
            for msg in (
                {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'},
                {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                 'params': {'name': 'guardian_doctor', 'arguments': {'unknown': True}}},
                {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                 'params': {'name': 'guardian_doctor', 'arguments': {'config': str(self.config_path)}}},
                {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
                 'params': {'name': 'guardian_doctor', 'arguments': {}}},
            )
        )
        with patch.dict(os.environ, {'PATH': str(self.shims), 'HOME': str(self.home)}, clear=False):
            self.assertEqual(mcp.serve(str(self.config_path), io.BytesIO(requests), output), 0)
            cli_payload = doctor.run_doctor(str(self.config_path))
        responses = [json.loads(line) for line in output.getvalue().decode('utf-8').splitlines()]
        tools = {tool['name']: tool for tool in responses[0]['result']['tools']}
        self.assertIn('guardian_doctor', tools)
        self.assertIs(tools['guardian_doctor']['annotations']['readOnlyHint'], True)
        self.assertIs(tools['guardian_doctor']['annotations']['destructiveHint'], False)
        self.assertIs(tools['guardian_doctor']['inputSchema']['additionalProperties'], False)
        self.assertEqual(responses[1]['error']['code'], -32602)
        self.assertEqual(responses[2]['error']['code'], -32602)
        self.assertFalse(responses[3]['result']['isError'])
        self.assertEqual(responses[3]['result']['structuredContent'], cli_payload)
        self.assertEqual(json.loads(responses[3]['result']['content'][0]['text']), cli_payload)

    def test_guardian_doctor_fresh_home_zero_writes_and_stdin_devnull_isolation(self):
        fresh_home = self.root / 'mcp_fresh_home'
        fresh_home.mkdir(mode=0o700)
        stdin_hungry_dir = self.root / 'stdin_hungry'
        stdin_hungry_dir.mkdir()
        hungry_shims = _make_shim_dir(
            stdin_hungry_dir,
            nmap_script='#!/bin/sh\nread stolen || true\nprintf "Nmap version 7.98\\n"\n',
            ip_script='#!/bin/sh\nread stolen || true\nprintf "ip utility, iproute2-6.19.0\\n"\n',
        )
        proc = self._spawn_mcp(config=None, path_env=str(hungry_shims), home_env=fresh_home)
        wire = (
            _frame_bytes({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                          'params': {'name': 'guardian_doctor', 'arguments': {}}})
            + _frame_bytes({'jsonrpc': '2.0', 'id': 2, 'method': 'ping'})
        )
        stdout, stderr = proc.communicate(wire, timeout=15)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(stderr, b'')
        replies = _parse_framed_stream(stdout)
        self.assertEqual([r['id'] for r in replies], [1, 2])
        doc = replies[0]['result']['structuredContent']
        self.assertEqual(doc['config']['status'], 'missing')
        self.assertEqual(doc['tools']['nmap']['version'], '7.98')
        self.assertEqual(doc['tools']['ip']['version'], '6.19.0')
        self.assertEqual(replies[1]['result'], {})
        self.assertEqual(list(fresh_home.rglob('*')), [])

    def test_closed_stdout_pipe_exits_zero_line_and_framed(self):
        for name, payload in (
            ('line', b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
            ('framed', _frame_bytes({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})),
        ):
            with self.subTest(mode=name):
                proc = self._spawn_mcp(config=self.config_path)
                proc.stdout.close()
                try:
                    proc.stdin.write(payload)
                    proc.stdin.flush()
                except BrokenPipeError:
                    pass
                proc.stdin.close()
                stderr = proc.stderr.read()
                proc.stderr.close()
                code = proc.wait(timeout=10)
                self.assertEqual(code, 0)
                self.assertEqual(stderr, b'')

    def test_content_length_framing_malformed_header_recovery(self):
        ping = {'jsonrpc': '2.0', 'id': 99, 'method': 'ping'}
        framed_ping = _frame_bytes(ping)
        cases = [
            ('negative', b'Content-Length: -1\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}' + framed_ping, -32600),
            ('non_numeric', b'Content-Length: abc\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}' + framed_ping, -32600),
            ('content_type_only',
             b'Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{"id":1}' + framed_ping, -32600),
            ('conflicting',
             b'Content-Length: 10\r\nContent-Length: 20\r\n\r\n{"id":1,"x":2}' + framed_ping, -32600),
            ('21_digit',
             b'Content-Length: ' + b'9' * 21 + b'\r\n\r\n{"id":1}' + framed_ping, -32600),
            ('missing_blank_line',
             b'Content-Length: 40\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}' + framed_ping, -32600),
            ('missing_blank_line_oversized',
             b'Content-Length: 40\r\n' + b'x' * (mcp.MAX_HEADER_BYTES + 200) + framed_ping, -32600),
            ('too_short_length',
             b'Content-Length: 10\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}' + framed_ping, -32700),
            ('moderate_oversized_drained',
             f'Content-Length: {mcp.MAX_REQUEST + 128}\r\n\r\n'.encode('ascii')
             + b'a' * (mcp.MAX_REQUEST + 128) + framed_ping, -32600),
        ]
        for label, wire, expected_error_code in cases:
            with self.subTest(case=label):
                output = io.BytesIO()
                code = mcp.serve(str(self.config_path), io.BytesIO(wire), output)
                self.assertEqual(code, 0)
                replies = _parse_framed_stream(output.getvalue())
                self.assertEqual(len(replies), 2, f'{label}: got {replies}')
                self.assertEqual(replies[0]['error']['code'], expected_error_code)
                self.assertEqual(replies[1], {'jsonrpc': '2.0', 'id': 99, 'result': {}})

    def test_truncated_and_full_oversized_frames_with_stdin_open_never_stall(self):
        proc = self._spawn_mcp(config=self.config_path)
        try:
            # 1. Truncated oversized frame (65537 declared, short body) + 2 framed pings with stdin open
            proc.stdin.write(
                f'Content-Length: {mcp.MAX_REQUEST + 1}\r\n\r\n'.encode('ascii')
                + b'{"abandoned":true}'
                + _frame_bytes({'jsonrpc': '2.0', 'id': 10, 'method': 'ping'})
                + _frame_bytes({'jsonrpc': '2.0', 'id': 11, 'method': 'ping'})
            )
            proc.stdin.flush()
            self.assertEqual(_read_one_framed(proc.stdout)['error']['code'], -32600)
            self.assertEqual(_read_one_framed(proc.stdout), {'jsonrpc': '2.0', 'id': 10, 'result': {}})
            self.assertEqual(_read_one_framed(proc.stdout), {'jsonrpc': '2.0', 'id': 11, 'result': {}})

            # 2. Full 70 KB oversized JSON frame + 2 framed pings with stdin open
            oversized_body = b'{"pad":"' + b'a' * 69990 + b'"}'
            self.assertEqual(len(oversized_body), 70000)
            proc.stdin.write(
                b'Content-Length: 70000\r\n\r\n'
                + oversized_body
                + _frame_bytes({'jsonrpc': '2.0', 'id': 20, 'method': 'ping'})
                + _frame_bytes({'jsonrpc': '2.0', 'id': 21, 'method': 'ping'})
            )
            proc.stdin.flush()
            self.assertEqual(_read_one_framed(proc.stdout)['error']['code'], -32600)
            self.assertEqual(_read_one_framed(proc.stdout), {'jsonrpc': '2.0', 'id': 20, 'result': {}})
            self.assertEqual(_read_one_framed(proc.stdout), {'jsonrpc': '2.0', 'id': 21, 'result': {}})

            # 3. Huge 20-digit declared Content-Length with stdin open + 2 framed pings
            proc.stdin.write(b'Content-Length: ' + b'9' * 20 + b'\r\n\r\n')
            proc.stdin.flush()
            err = _read_one_framed(proc.stdout)
            self.assertEqual(err['error']['code'], -32600)
            self.assertEqual(err['error']['message'], 'Request too large')
            proc.stdin.write(
                b'{"abandoned":true}'
                + _frame_bytes({'jsonrpc': '2.0', 'id': 30, 'method': 'ping'})
                + _frame_bytes({'jsonrpc': '2.0', 'id': 31, 'method': 'ping'})
            )
            proc.stdin.flush()
            self.assertEqual(_read_one_framed(proc.stdout), {'jsonrpc': '2.0', 'id': 30, 'result': {}})
            self.assertEqual(_read_one_framed(proc.stdout), {'jsonrpc': '2.0', 'id': 31, 'result': {}})

            proc.stdin.close()
            stderr = proc.stderr.read()
            code = proc.wait(timeout=10)
            self.assertEqual(code, 0)
            self.assertEqual(stderr, b'')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                with contextlib.suppress(OSError):
                    stream.close()

    def test_huge_20_digit_content_length_does_not_hang_with_stdin_open(self):
        proc = self._spawn_mcp(config=self.config_path)
        try:
            proc.stdin.write(b'Content-Length: ' + b'9' * 20 + b'\r\n\r\n')
            proc.stdin.flush()
            first = _read_one_framed(proc.stdout)
            self.assertEqual(first['error']['code'], -32600)
            self.assertEqual(first['error']['message'], 'Request too large')

            # Send un-newlined trailing noise glued directly to a valid framed ping
            proc.stdin.write(b'{"abandoned":true}' + _frame_bytes({'jsonrpc': '2.0', 'id': 7, 'method': 'ping'}))
            proc.stdin.flush()
            second = _read_one_framed(proc.stdout)
            self.assertEqual(second, {'jsonrpc': '2.0', 'id': 7, 'result': {}})

            proc.stdin.close()
            stderr = proc.stderr.read()
            code = proc.wait(timeout=10)
            self.assertEqual(code, 0)
            self.assertEqual(stderr, b'')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                with contextlib.suppress(OSError):
                    stream.close()

    def test_exception_safety_and_control_exceptions_not_swallowed(self):
        # Unexpected RuntimeError with a home path returns sanitized -32603, empty stderr, server stays alive
        wire = (
            _frame_bytes({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                          'params': {'name': 'guardian_doctor', 'arguments': {}}})
            + _frame_bytes({'jsonrpc': '2.0', 'id': 2, 'method': 'ping'})
        )
        output = io.BytesIO()
        stderr = io.StringIO()
        with (
            patch.object(doctor, 'run_doctor', side_effect=RuntimeError('/home/example-user/private/boom')),
            contextlib.redirect_stderr(stderr),
        ):
            code = mcp.serve(str(self.config_path), io.BytesIO(wire), output)
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), '')
        replies = _parse_framed_stream(output.getvalue())
        self.assertEqual(replies[0], {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32603, 'message': 'Internal error'}})
        self.assertEqual(replies[1], {'jsonrpc': '2.0', 'id': 2, 'result': {}})
        self.assertNotIn('/home/', output.getvalue().decode('utf-8'))

        # BrokenPipeError inside handler is not swallowed as a tool error; serve exits 0 cleanly
        output_bp = io.BytesIO()
        with patch.object(doctor, 'run_doctor', side_effect=BrokenPipeError('pipe gone')):
            code = mcp.serve(str(self.config_path), io.BytesIO(wire), output_bp)
        self.assertEqual(code, 0)
        self.assertEqual(output_bp.getvalue(), b'')

        # KeyboardInterrupt and SystemExit are never swallowed
        for exc_cls in (KeyboardInterrupt, SystemExit):
            with self.subTest(exc=exc_cls.__name__):
                with patch.object(doctor, 'run_doctor', side_effect=exc_cls()):
                    with self.assertRaises(exc_cls):
                        mcp.serve(str(self.config_path), io.BytesIO(wire), io.BytesIO())

    def test_framed_and_line_delimited_modes_reply_in_matching_format(self):
        wire = (
            _frame_bytes({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
            + b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
            + _frame_bytes({'jsonrpc': '2.0', 'id': 3, 'method': 'ping'})
        )
        output = io.BytesIO()
        self.assertEqual(mcp.serve(str(self.config_path), io.BytesIO(wire), output), 0)
        buf = io.BytesIO(output.getvalue())
        first = _read_one_framed(buf)
        second = json.loads(buf.readline().decode('utf-8'))
        third = _read_one_framed(buf)
        self.assertEqual(first, {'jsonrpc': '2.0', 'id': 1, 'result': {}})
        self.assertEqual(second, {'jsonrpc': '2.0', 'id': 2, 'result': {}})
        self.assertEqual(third, {'jsonrpc': '2.0', 'id': 3, 'result': {}})
        self.assertEqual(buf.read(), b'')


if __name__ == '__main__':
    unittest.main()
