from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from coldguardian import advisories, certs, cli, fleet, hostwatch, mcp, model, notify, scan, sinks
from coldguardian.report import safe_finding
from test_profiles import BASELINE, lab_config, recorded
from test_retention_churn import LAN, SCANNER
from test_scan_report import SCHEMA, matches_contract


NEAR_EXPIRY = 1906545600
FAR_EXPIRY = 2682374400
DAY = 86400


def _der_tlv(tag, value):
    length = len(value)
    if length < 0x80:
        size = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, 'big')
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + value


def _synthetic_cert_pem(common_name, not_before, not_after):
    oid_sha256_ecdsa = _der_tlv(0x06, bytes([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]))
    alg = _der_tlv(0x30, oid_sha256_ecdsa)
    oid_cn = _der_tlv(0x06, bytes([0x55, 0x04, 0x03]))
    name = _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, oid_cn + _der_tlv(0x0c, common_name.encode('ascii')))))
    validity = _der_tlv(0x30, _der_tlv(*not_before) + _der_tlv(*not_after))
    spki = _der_tlv(0x30, alg + _der_tlv(0x03, b'\x00\x04' + b'\x01' * 32))
    ext = _der_tlv(0xa3, _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, bytes([0x55, 0x1d, 0x0e])) + _der_tlv(0x04, b'\x00' * 200))))
    tbs = _der_tlv(
        0x30,
        _der_tlv(0xa0, _der_tlv(0x02, b'\x02'))
        + _der_tlv(0x02, b'\x01')
        + alg
        + name
        + validity
        + name
        + spki
        + ext,
    )
    der = _der_tlv(0x30, tbs + alg + _der_tlv(0x03, b'\x00' + b'\x00' * 16))
    return ssl.DER_cert_to_PEM_cert(der)


def _write_test_certs(directory):
    near = directory / 'near.crt'
    far = directory / 'far.crt'
    near.write_text(_synthetic_cert_pem('coldguardian.test', (0x17, b'300101000000Z'), (0x17, b'300601120000Z')))
    far.write_text(_synthetic_cert_pem('far.coldguardian.test', (0x17, b'300101000000Z'), (0x18, b'20550101000000Z')))
    return near, far
SS = b'\n'.join([
    b'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=21,fd=3))',
    b'tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=21,fd=4))',
    b'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("resolved",pid=21,fd=5))',
    b'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=21,fd=6))',
    b'tcp LISTEN 0 128 [::1]:631 [::]:* users:(("cupsd",pid=21,fd=7))',
    b'udp UNCONN 0 0 [fe80::5054:ff:fe12:3456]%enp1s0:546 [::]:* users:(("dhcp",pid=21,fd=8))',
    b'tcp LISTEN 0 128 [2001:DB8:0::10]:8443 [::]:* users:(("proxy",pid=21,fd=9))',
    b'udp UNCONN 0 0 [::ffff:192.0.2.7]:5353 *:* users:(("mdns",pid=21,fd=10))',
    b'udp UNCONN 0 0 *:5355 *:* users:(("llmnr",pid=21,fd=11))',
    b'udp UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:* users:(("dhcp",pid=21,fd=12))',
]) + b'\n'


class ListenerAddressTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        exe = self.root / 'proc' / '21' / 'exe'
        exe.parent.mkdir(parents=True)
        exe.symlink_to('/usr/bin/fixture')
        self.enterContext(patch.object(hostwatch, 'ROOT', self.root))

    def listeners(self, output):
        with patch.object(hostwatch, 'command', return_value=output):
            return hostwatch.listeners()

    def test_dual_stack_tcp_and_udp_rows_are_normalized_and_classified(self):
        rows, complete = self.listeners(SS)
        self.assertTrue(complete)
        self.assertEqual([(r['protocol'], safe_finding(r)['address'], r['port'], safe_finding(r)['exposure']) for r in rows], [
            ('tcp', '0.0.0.0', 22, 'wildcard'),
            ('tcp', '127.0.0.1', 631, 'loopback'),
            ('udp', '127.0.0.53%lo', 53, 'loopback'),
            ('tcp', '[::]', 22, 'wildcard'),
            ('tcp', '[::1]', 631, 'loopback'),
            ('udp', '[fe80::5054:ff:fe12:3456]%enp1s0', 546, 'link_local'),
            ('tcp', '[2001:db8::10]', 8443, 'address'),
            ('udp', '[::ffff:192.0.2.7]', 5353, 'address'),
            ('udp', '*', 5355, 'wildcard'),
            ('udp', '0.0.0.0%eth0', 68, 'wildcard'),
        ])

    def test_ipv4_rows_keep_their_existing_shape(self):
        rows, _ = self.listeners(SS)
        self.assertEqual(rows[0], {'category': 'host_listener', 'protocol': 'tcp', 'address': '0.0.0.0', 'port': 22,
                                   'process': 'sshd', 'pid': 21, 'binary': '/usr/bin/fixture'})
        self.assertNotIn('exposure', rows[0])

    def test_malformed_addresses_mark_attribution_incomplete(self):
        for local in (b'::1:22', b'[192.0.2.1]:22', b'[::]%bad/name:22', b'[::]%:22', b'01.2.3.4:22',
                      b'[fe80::1%eth0]:22', b'host.example:22', b'[::]:0', b'[::]:65536'):
            with self.subTest(local=local):
                rows, complete = self.listeners(b'tcp LISTEN 0 128 ' + local + b' 0.0.0.0:* users:(("x",pid=21,fd=3))\n')
                self.assertEqual(rows, [])
                self.assertFalse(complete)

    def test_fleet_probe_rejects_invalid_addresses_and_normalizes_valid_ones(self):
        rows, _ = self.listeners(SS)
        self.assertTrue(all(map(fleet.valid_listener, rows)))
        row = rows[0]
        for address in ('fe80::1', '192.0.2.1 ', 'anything', '[::]%a b', '[192.0.2.1]', '::ffff:192.0.2.1'):
            with self.subTest(address=address):
                self.assertFalse(fleet.valid_listener(dict(row, address=address)))
        probe = {'version': 1, 'listeners': rows, 'attributed': True, 'hashes': {}, 'readable': True}
        self.assertEqual(fleet.parse_probe(json.dumps(probe).encode())['listeners'], rows)
        sent = ['[FE80::1]%eth0', '[::0]', '[::ffff:c000:201]', '[::ffff:192.0.2.1]', '[0:0:0:0:0:ffff:c000:201]']
        probe['listeners'] = [dict(row, address=address) for address in sent]
        parsed = fleet.parse_probe(json.dumps(probe).encode())['listeners']
        self.assertEqual([r['address'] for r in parsed],
                         ['[fe80::1]%eth0', '[::]', '[::ffff:192.0.2.1]', '[::ffff:192.0.2.1]', '[::ffff:192.0.2.1]'])

    def test_ipv4_mapped_addresses_use_dotted_form_on_every_python(self):
        for text in ('[::ffff:c000:201]', '[::FFFF:192.0.2.1]'):
            with self.subTest(text=text):
                self.assertEqual(hostwatch.listener_address(text), ('[::ffff:192.0.2.1]', 'address'))
        self.assertEqual(hostwatch.listener_address('[::ffff:7f00:1]'), ('[::ffff:127.0.0.1]', 'loopback'))

    def test_existing_ipv4_alert_identities_are_unchanged(self):
        items = notify.notification_items([
            scan.finding('new_ports', ip='192.0.2.9', ports=[22, 80]),
            scan.finding('risky_service', ip='192.0.2.9', port=23, rule='telnet'),
            scan.finding('host_listener', protocol='tcp', address='0.0.0.0', port=22),
        ])
        self.assertEqual(set(items), {'new_ports:192.0.2.9:22, 80', 'risky_service:192.0.2.9:23:telnet'})


class CertificateAlertTests(unittest.TestCase):
    def test_virtual_hosts_on_one_endpoint_page_separately(self):
        same = dict(ip='192.0.2.5', port=443, severity='critical', days_left=1, not_after='2030-06-01T12:00:00Z')
        items = notify.notification_items([
            scan.finding('tls_expiry', server_name='a.example', **same),
            scan.finding('tls_expiry', server_name='b.example', **same),
            scan.finding('tls_expiry', server_name='B.Example', **same),
        ])
        self.assertEqual(len(items), 2)
        self.assertEqual(sorted(slot['text'] for slot in items.values()), [
            'TLS certificate at 192.0.2.5:443 (a.example) expires in 1 days. Review the local report.',
            'TLS certificate at 192.0.2.5:443 (b.example) expires in 1 days. Review the local report.',
        ])
        self.assertTrue(all(slot['page_events'] == {'tls_expiry'} for slot in items.values()))
        without_sni = notify.notification_items([scan.finding('tls_expiry', **same)])
        self.assertFalse(without_sni.keys() & items.keys())


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.near, self.far = _write_test_certs(self.dir)
        self.enterContext(patch('socket.create_connection', side_effect=AssertionError('unexpected network access')))

    def config(self, **checks):
        return scan.config({'lan_cidr': str(LAN), 'hosts': {'scanner': SCANNER}, 'tls_checks': checks})

    def test_der_validity_parses_utc_and_generalized_time(self):
        for cert in (self.near, self.far):
            der = ssl.PEM_cert_to_DER_cert(cert.read_text())
            self.assertTrue(der.startswith(b'\x30\x82'))
            self.assertTrue(certs.tlv(der, 0)[1].startswith(b'\x30\x82'))
        self.assertEqual(certs.file_expiry(str(self.near)), NEAR_EXPIRY)
        self.assertEqual(certs.file_expiry(str(self.far)), FAR_EXPIRY)
        chain = self.dir / 'chain.pem'
        chain.write_bytes(self.far.read_bytes() + self.near.read_bytes())
        self.assertEqual(certs.file_expiry(str(chain)), NEAR_EXPIRY)

    def test_malformed_certificates_are_rejected(self):
        der = ssl.PEM_cert_to_DER_cert(self.near.read_text())
        for bad in (b'', der[:40], der + b'\x00', b'\x31' + der[1:], b'\x30\x85' + der[2:]):
            with self.subTest(bad=bad[:4]), self.assertRaises(ValueError):
                certs.not_after(bad)
        for content in (b'', b'not a certificate', b'-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n', b'\xff'):
            path = self.dir / 'bad.pem'
            path.write_bytes(content)
            with self.subTest(content=content[:12]), self.assertRaises((ValueError, UnicodeError)):
                certs.file_expiry(str(path))

    def test_files_are_read_without_following_links_and_with_a_size_cap(self):
        link = self.dir / 'link.pem'
        link.symlink_to(self.near)
        with self.assertRaises(OSError):
            certs.file_expiry(str(link))
        with self.assertRaises(ValueError):
            certs.file_expiry(str(self.dir))
        big = self.dir / 'big.pem'
        big.write_bytes(self.near.read_bytes() + b'\n' * certs.MAX_PEM)
        with self.assertRaises(ValueError):
            certs.file_expiry(str(big))
        fifo = self.dir / 'fifo.pem'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            certs.file_expiry(str(fifo))

    def test_thresholds_and_coverage_gaps(self):
        missing = str(self.dir / 'missing.pem')
        c = self.config(files=[str(self.near), missing])
        for left, severity, days in ((30 * DAY, None, None), (14 * DAY, None, None), (14 * DAY - 1, 'warning', 13),
                                     (3 * DAY, 'warning', 3), (3 * DAY - 1, 'critical', 2), (1, 'critical', 0),
                                     (0, 'expired', 0), (-DAY - 1, 'expired', -2)):
            with self.subTest(left=left):
                findings, status = certs.collect(c, now=NEAR_EXPIRY - left)
                self.assertEqual(status, 'incomplete')
                self.assertIn(scan.finding('coverage', component='tls_certificates', path=missing), findings)
                expiring = [f for f in findings if f['category'] == 'tls_expiry']
                if severity is None:
                    self.assertEqual(expiring, [])
                else:
                    self.assertEqual(expiring, [scan.finding('tls_expiry', severity=severity, days_left=days,
                                                             not_after='2030-06-01T12:00:00Z',
                                                             path=str(self.near))])
        custom = self.config(files=[str(self.near)], warning_days=60, critical_days=30)
        self.assertEqual([f['severity'] for f in certs.collect(custom, now=NEAR_EXPIRY - 45 * DAY)[0]], ['warning'])

    def test_endpoint_handshake_is_bounded_unverified_and_in_scope(self):
        der = ssl.PEM_cert_to_DER_cert(self.near.read_text())
        connection = MagicMock()
        wrapped = MagicMock()
        wrapped.__enter__.return_value.getpeercert.return_value = der
        c = self.config(endpoints=[{'host': 'scanner', 'port': 8443, 'server_name': 'nas.example.test'},
                                   {'host': '::1', 'port': 443}])
        with patch('socket.create_connection', return_value=connection) as connect, \
                patch.object(ssl.SSLContext, 'wrap_socket', return_value=wrapped) as wrap:
            findings, status = certs.collect(c, now=NEAR_EXPIRY - DAY)
        self.assertEqual(status, 'ok')
        self.assertEqual([call.args for call in connect.call_args_list], [((SCANNER, 8443),), (('::1', 443),)])
        self.assertEqual({call.kwargs['timeout'] for call in connect.call_args_list}, {certs.TIMEOUT})
        self.assertEqual([call.kwargs['server_hostname'] for call in wrap.call_args_list], ['nas.example.test', None])
        self.assertEqual([call.args for call in wrap.call_args_list], [(connection.__enter__.return_value,)] * 2)
        self.assertEqual([(f['ip'], f['severity']) for f in findings], [(SCANNER, 'critical'), ('::1', 'critical')])
        with patch('socket.create_connection', side_effect=TimeoutError()):
            findings, status = certs.collect(c, now=NEAR_EXPIRY - DAY)
        self.assertEqual(status, 'incomplete')
        self.assertEqual({f['component'] for f in findings}, {'tls_certificates'})
        findings, status = certs.collect(c, excluded={SCANNER, '::1'}, now=0)
        self.assertEqual((status, len(findings)), ('incomplete', 2))

    def test_configuration_is_validated_and_kept_out_of_the_fingerprint(self):
        base = {'lan_cidr': str(LAN), 'hosts': {'scanner': SCANNER}}
        fingerprint = scan.config(base)['_fingerprint']
        good = scan.config(dict(base, tls_checks={'files': ['/etc/ssl/a.pem', '/etc/ssl/a.pem']}, advisories='/var/lib/kev.json'))
        self.assertEqual(good['_fingerprint'], fingerprint)
        self.assertEqual(good['tls_checks'], {'files': ['/etc/ssl/a.pem'], 'endpoints': [], 'warning_days': 14, 'critical_days': 3})
        self.assertEqual(scan.config(dict(base, tls_checks={'endpoints': [{'host': str(LAN[3]), 'port': 443}]}))['tls_checks']['endpoints'],
                         [{'host': str(LAN[3]), 'port': 443}])
        for checks in ({}, {'files': []}, {'files': ['relative.pem']}, {'files': ['/a\x00']}, {'files': ['/a'], 'extra': 1},
                       {'files': ['/a'], 'warning_days': 3, 'critical_days': 3}, {'files': ['/a'], 'critical_days': 0},
                       {'endpoints': [{'host': '192.0.2.10', 'port': 443}]}, {'endpoints': [{'host': 'unknown', 'port': 443}]},
                       {'endpoints': [{'host': 'scanner', 'port': 0}]}, {'endpoints': [{'host': 'scanner'}]},
                       {'endpoints': [{'host': 'scanner', 'port': 443, 'server_name': 'bad name'}]},
                       {'endpoints': [{'host': 'fe80::1%eth0', 'port': 443}]}, {'endpoints': 'scanner:443'}, []):
            with self.subTest(checks=checks), self.assertRaises(ValueError):
                scan.config(dict(base, tls_checks=checks))
        for path in ('kev.json', '', None, '/a\x00'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                scan.config(dict(base, advisories=path))


class AdvisoryTests(unittest.TestCase):
    SERVICES = [
        scan.finding('service', ip='192.0.2.5', port=22, service='ssh', product='OpenSSH', version='8.9p1 Ubuntu 3ubuntu0.1'),
        scan.finding('service', ip='192.0.2.6', port=443, service='https', product='ExampleGate'),
        scan.finding('service', ip='192.0.2.7', port=80, service='http'),
    ]

    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.dir / 'kev.json'

    def catalog(self, entries, raw=None):
        self.path.write_text(raw if raw is not None else json.dumps({'title': 'fixture', 'vulnerabilities': entries}))
        return advisories.collect(str(self.path), self.SERVICES)

    def test_version_and_product_matches(self):
        findings, status = self.catalog([
            {'cveID': 'CVE-2099-0001', 'vendorProject': 'Fixture', 'product': 'openssh', 'versions': ['8.9p1']},
            {'cveID': 'CVE-2099-0002', 'product': 'OpenSSH', 'versions': ['9.0p1']},
            {'cveID': 'CVE-2099-0003', 'product': 'ExampleGate', 'shortDescription': 'ignored free text'},
            {'cveID': 'CVE-2099-0003', 'product': 'ExampleGate'},
            {'cveID': 'CVE-2099-0005', 'product': 'examplegate'},
            {'cveID': 'CVE-2099-0004', 'product': 'Unobserved & Product (v2)'},
        ])
        self.assertEqual(status, 'ok')
        self.assertEqual(findings, [
            scan.finding('kev_match', ip='192.0.2.5', port=22, product='OpenSSH', cve='CVE-2099-0001', match='version',
                         version='8.9p1 Ubuntu 3ubuntu0.1'),
            scan.finding('kev_match', ip='192.0.2.6', port=443, product='ExampleGate', cve='CVE-2099-0003', match='product',
                         count=2),
        ])
        self.assertEqual(list(map(safe_finding, findings)), findings)

    def test_only_version_matches_page_and_product_leads_stay_one_per_endpoint(self):
        entries = [{'cveID': f'CVE-2099-{n:04d}', 'product': 'ExampleGate'} for n in range(1000, 1500)]
        entries += [{'cveID': f'CVE-2098-{n:04d}', 'product': 'OpenSSH'} for n in range(1000, 1300)]
        entries.append({'cveID': 'CVE-2099-0001', 'product': 'OpenSSH', 'versions': ['8.9p1']})
        services = [dict(service, ip=f'192.0.2.{host}') for host in range(10, 60) for service in self.SERVICES]
        self.path.write_text(json.dumps({'vulnerabilities': entries}))
        findings, status = advisories.collect(str(self.path), services)
        self.assertEqual(status, 'ok')
        leads = [f for f in findings if f['match'] == 'product']
        self.assertEqual(len(leads), 100)
        self.assertEqual({(f['product'], f['cve'], f['count']) for f in leads},
                         {('OpenSSH', 'CVE-2098-1000', 300), ('ExampleGate', 'CVE-2099-1000', 500)})
        items = notify.notification_items(findings)
        self.assertEqual(len(items), 50)
        self.assertEqual({key.rsplit(':', 1)[1] for key in items}, {'CVE-2099-0001'})
        self.assertTrue(all(slot['page_events'] == {'kev_match'} for slot in items.values()))
        self.assertLess(len(items), notify.MAX_SAVED)

    def test_invalid_or_unsafe_catalogs_are_rejected(self):
        valid = {'cveID': 'CVE-2099-0001', 'product': 'OpenSSH'}
        for entries, raw in (
            (None, '{"vulnerabilities": []'), (None, '[]'), (None, '{"vulnerabilities": {}}'),
            (None, '{"vulnerabilities": [], "vulnerabilities": []}'),
            ([dict(valid, cveID='CVE-99-1')], None), ([dict(valid, product='')], None),
            ([dict(valid, product='bad\nname')], None), ([dict(valid, versions=[])], None),
            ([dict(valid, versions='8.9p1')], None), ([valid, 'entry'], None), (None, '\xff'),
        ):
            with self.subTest(entries=entries, raw=raw):
                self.assertEqual(self.catalog(entries, raw), ([scan.finding('coverage', component='advisory_catalog')], 'incomplete'))
        link = self.dir / 'link.json'
        self.catalog([valid])
        link.symlink_to(self.path)
        self.assertEqual(advisories.collect(str(link), self.SERVICES)[1], 'incomplete')
        with patch.object(advisories, 'MAX_CATALOG', 16):
            self.assertEqual(advisories.collect(str(self.path), self.SERVICES)[1], 'incomplete')
        self.assertEqual(advisories.collect(str(self.dir), self.SERVICES)[1], 'incomplete')


class PortStateTests(unittest.TestCase):
    def xml(self, ports='', extra='<extraports state="closed" count="65534"/>'):
        return (f'<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>'
                f'<ports>{extra}<port protocol="tcp" portid="80"><state state="open"/></port>{ports}</ports></host>'
                '<runstats><finished exit="success"/></runstats></nmaprun>')

    def test_only_open_or_closed_ports_count_as_rechecked(self):
        everything = set(range(1, 65536))
        filtered_22 = '<port protocol="tcp" portid="22"><state state="filtered"/></port>'
        for xml, permitted, ip, expected in (
            (self.xml(), everything, '192.0.2.5', 'closed'),
            (self.xml(), everything, '192.0.2.6', None),
            (self.xml(), None, '192.0.2.5', None),
            (self.xml(), {80, 443}, '192.0.2.5', None),
            (self.xml(filtered_22), everything, '192.0.2.5', 'filtered'),
            (self.xml(extra='<extraports state="filtered" count="65534"/>'), everything, '192.0.2.5', 'filtered'),
            (self.xml(extra='<extraports state="closed" count="60000"/><extraports state="filtered" count="5534"/>'),
             everything, '192.0.2.5', None),
        ):
            with self.subTest(xml=xml, permitted=permitted if permitted is not everything else "all", ip=ip):
                self.assertEqual(scan.port_state(xml, ip, 22, permitted), expected)
        self.assertEqual(scan.port_state(self.xml(), '192.0.2.5', 80, everything), 'open')

    def test_extrareasons_port_lists_settle_mixed_and_top_ports_groups(self):
        everything = set(range(1, 65536))
        closed = '<extraports state="closed" count="60000"><extrareasons reason="conn-refused" count="60000" proto="tcp" ports="{}"/></extraports>'
        filtered = '<extraports state="filtered" count="5534"><extrareasons reason="no-response" count="5534" proto="tcp" ports="{}"/></extraports>'
        for extra, permitted, port, expected in (
            (closed.format('22,80-90') + filtered.format('91-100'), everything, 22, 'closed'),
            (closed.format('22,80-90') + filtered.format('91-100'), None, 85, 'closed'),
            (closed.format('22,80-90') + filtered.format('91-100'), None, 95, 'filtered'),
            (closed.format('22,80-90'), None, 22, 'closed'),
            (closed.format('80-90') + filtered.format('91-100'), everything, 22, None),
            (closed.format('80-90'), None, 22, None),
            (closed.format('22') + filtered.format('20-30'), everything, 22, None),
            (closed.format('22,9-x') + filtered.format('91-100'), everything, 22, None),
            (closed.format('30-20') + filtered.format('91-100'), everything, 22, None),
            (closed.format('22').replace('proto="tcp"', 'proto="udp"') + filtered.format('91-100'), everything, 22, None),
            (closed.format('22').replace(' proto="tcp"', ''), None, 22, 'closed'),
            (closed.format('22').replace('proto="tcp"', 'proto="udp"'), everything, 22, None),
            (closed.format('80-90'), everything, 22, None),
            (closed.format('22,,23'), everything, 22, None),
            (closed.format(',22'), everything, 22, None),
            (closed.format('22,'), everything, 22, None),
            (closed.format(''), everything, 22, None),
            *((closed.format(text), everything, 22, None)
              for text in ('2_2-23', '2_2', '+22', ' 22', '22 ', '0-22', '22-65536', '\u0662\u0662', '22-2_3')),
            (closed.replace(' ports="{}"', ''), everything, 22, 'closed'),
        ):
            with self.subTest(extra=extra, top_ports=permitted is None, port=port):
                self.assertEqual(scan.port_state(self.xml(extra=extra), '192.0.2.5', port, permitted), expected)

    def test_deep_scan_reports_only_unconfirmed_recheck_endpoints(self):
        recheck = {('172.31.250.2', 22), ('172.31.250.2', 23), ('172.31.250.3', 22)}
        filtered = lambda text: text.replace('<extraports state="closed" count="65533">', '<extraports state="filtered" count="65533">')
        for transform, expected in ((lambda text: text, []), (filtered, [('172.31.250.2', 23)])):
            with self.subTest(expected=expected), patch.object(scan, 'command', recorded('deep', [], transform)):
                findings = scan.scan(lab_config(), 'deep', BASELINE, recheck=recheck)[1]
            self.assertEqual([(f['ip'], f['port']) for f in findings if f.get('component') == 'advisory_recheck'], expected)

    def test_top_ports_scan_with_mixed_groups_trusts_listed_closed_ports(self):
        recheck = {('172.31.250.2', 22), ('172.31.250.2', 23), ('172.31.250.2', 65100)}
        split = ('<extraports state="closed" count="64998"><extrareasons reason="conn-refused" count="64998" proto="tcp" '
                 'ports="1-21,23-31336,31338-65000"/></extraports><extraports state="filtered" count="535">'
                 '<extrareasons reason="no-response" count="535" proto="tcp" ports="65001-65535"/></extraports>')
        original = re.compile(r'<extraports state="closed" count="65533">.*?</extraports>', re.S)
        listed = lambda text: original.sub(split, text)
        unlisted = lambda text: re.sub(r' ports="[^"]*"', '', listed(text))
        for transform, expected in ((listed, [('172.31.250.2', 65100)]),
                                    (unlisted, [('172.31.250.2', 23), ('172.31.250.2', 65100)])):
            with self.subTest(expected=expected), patch.object(scan, 'command', recorded('deep', [], transform)):
                findings = scan.scan(lab_config(), 'deep', BASELINE, 65535, recheck=recheck)[1]
            self.assertEqual([(f['ip'], f['port']) for f in findings if f.get('component') == 'advisory_recheck'], expected)


class ScanIntegrationTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out, self.config = base / 'reports', base / 'config.json'
        self.out.mkdir()
        self.catalog = base / 'kev.json'
        self.catalog.write_text(json.dumps({'vulnerabilities': [
            {'cveID': 'CVE-2099-0001', 'product': 'OpenSSH', 'versions': ['8.9p1']}]}))
        self.near, _ = _write_test_certs(base)
        self.settings = dict(lan_cidr=str(LAN), hosts={'scanner': SCANNER}, ports='22', deep_exclusions=[],
                             output_dir=str(self.out), auth_paths=[], level='medium',
                             ntfy={'server': 'https://notify.example', 'topic': 'fixture'},
                             alerts=[{'kind': 'webhook', 'url': 'https://hooks.example/fixture'}],
                             tls_checks={'files': [str(self.near)]}, advisories=str(self.catalog))
        service = scan.finding('service', ip=SCANNER, port=22, service='ssh', product='OpenSSH', version='8.9p1')
        self.enterContext(patch('socket.socket', side_effect=AssertionError('unexpected network access')))
        self.enterContext(patch('subprocess.run', side_effect=AssertionError('unexpected process')))
        self.enterContext(patch.object(model, 'device_triage', side_effect=AssertionError('unexpected model')))
        self.enterContext(patch.object(cli, 'scan', return_value=({SCANNER: [22]}, [service])))
        self.enterContext(patch.object(cli, 'lan_macs', return_value={}))
        self.enterContext(patch.object(cli, 'collect', return_value=({}, [])))
        self.enterContext(patch.object(certs, 'time', MagicMock(time=lambda: NEAR_EXPIRY - 2 * DAY)))
        self.send = self.enterContext(patch.object(notify, 'send', return_value={'status': 'accepted'}))
        self.post = self.enterContext(patch.object(sinks, 'post', return_value={'status': 'accepted'}))

    def run_cli(self, *args):
        self.config.write_text(json.dumps(self.settings))
        with redirect_stdout(io.StringIO()) as out:
            code = cli.main(['--config', str(self.config), *args])
        return code, out.getvalue()

    def test_expiry_and_kev_reach_report_state_alerts_status_and_mcp(self):
        code, raw = self.run_cli('scan', '--deep', '--json')
        self.assertEqual(code, 1, raw)
        document = json.loads(raw)
        self.assertTrue(matches_contract(document, json.loads(SCHEMA.read_text())))
        tls, = [f for f in document['findings'] if f['category'] == 'tls_expiry']
        self.assertEqual((tls['severity'], tls['days_left'], tls['not_after']), ('critical', 2, '2030-06-01T12:00:00Z'))
        kev, = [f for f in document['findings'] if f['category'] == 'kev_match']
        self.assertEqual((kev['ip'], kev['cve'], kev['match'], kev['version']), (SCANNER, 'CVE-2099-0001', 'version', '8.9p1'))
        state = json.loads((self.out / 'state.json').read_text())
        self.assertEqual(state['tls_certificates']['status'], 'ok')
        self.assertEqual([f['severity'] for f in state['tls_certificates']['findings']], ['critical'])
        self.assertEqual([f['cve'] for f in state['advisories']['findings']], ['CVE-2099-0001'])
        lines = '\n'.join(line for call in self.send.call_args_list for line in call.args[0])
        self.assertIn('TLS certificate at a monitored file expires in 2 days', lines)
        self.assertIn('CVE-2099-0001 may affect OpenSSH on ' + SCANNER + ':22', lines)
        self.assertNotIn(str(self.near.parent), lines)
        posted = json.dumps([call.args for call in self.post.call_args_list])
        events = {event for call in self.post.call_args_list for alert in call.args[1]['alerts'] for event in alert['events']}
        self.assertLessEqual({'tls_expiry', 'kev_match'}, events)
        self.assertNotIn(str(self.near.parent), posted)
        self.assertNotIn('CVE-2099-0001', posted)
        self.assertIn('TLS certificate at', (self.out / 'latest.md').read_text())

        code, raw = self.run_cli('status', '--json')
        status = json.loads(raw)
        schema = json.loads(SCHEMA.with_name('command-outcome.schema.json').read_text())
        self.assertTrue(matches_contract(status, schema), raw)
        self.assertEqual(status['tls_certificates']['findings'][0]['severity'], 'critical')
        self.assertEqual(status['advisories']['findings'][0]['cve'], 'CVE-2099-0001')
        readback = mcp.guardian_status(str(self.config), {})
        self.assertEqual(readback['tls_certificates'], status['tls_certificates'])
        self.assertEqual(readback['advisories'], status['advisories'])

    def test_quick_scan_keeps_kev_results_and_broken_catalog_is_incomplete(self):
        self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 1)
        self.assertEqual(self.run_cli('scan', '--quick', '--json')[0], 1)
        status = json.loads(self.run_cli('status', '--json')[1])
        self.assertEqual(status['advisories']['findings'][0]['cve'], 'CVE-2099-0001')
        self.catalog.unlink()
        self.catalog.symlink_to(self.out / 'state.json')
        code, raw = self.run_cli('scan', '--deep', '--json')
        self.assertIn('advisory_catalog', {f.get('component') for f in json.loads(raw)['findings']})
        code, raw = self.run_cli('status', '--json')
        self.assertEqual((code, json.loads(raw)['advisories']['status']), (2, 'incomplete'))
        self.settings['advisories'] = '/elsewhere/kev.json'
        self.assertEqual(json.loads(self.run_cli('status', '--json')[1])['advisories'], {'status': 'incomplete', 'findings': []})

    def test_failed_deep_scan_keeps_prior_kev_findings_and_reports_incomplete(self):
        self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 1)
        failed = ({}, [scan.finding('coverage', component='tcp_scan', error_type='TimeoutExpired')])
        with patch.object(cli, 'scan', return_value=failed):
            self.run_cli('scan', '--deep', '--json')
        saved = json.loads((self.out / 'state.json').read_text())['advisories']
        self.assertEqual((saved['status'], [f['cve'] for f in saved['findings']]), ('incomplete', ['CVE-2099-0001']))
        code, raw = self.run_cli('status', '--json')
        status = json.loads(raw)
        self.assertEqual(code, 2)
        self.assertEqual((status['advisories']['status'], [f['cve'] for f in status['advisories']['findings']]),
                         ('incomplete', ['CVE-2099-0001']))
        self.assertEqual(mcp.guardian_status(str(self.config), {})['advisories'], status['advisories'])
        patched = scan.finding('service', ip=SCANNER, port=22, service='ssh', product='OpenSSH', version='9.9p1')
        with patch.object(cli, 'scan', return_value=({SCANNER: [22]}, [patched])):
            self.run_cli('scan', '--deep', '--json')
        self.assertEqual(json.loads(self.run_cli('status', '--json')[1])['advisories'], {'status': 'ok', 'findings': []})

    def advisories_after(self, scanned):
        with patch.object(cli, 'scan', return_value=scanned) as scanner:
            self.run_cli('scan', '--deep', '--json')
        self.assertEqual(scanner.call_args.kwargs['recheck'], {(SCANNER, 22)})
        saved = json.loads((self.out / 'state.json').read_text())['advisories']
        status = json.loads(self.run_cli('status', '--json')[1])['advisories']
        self.assertEqual(mcp.guardian_status(str(self.config), {})['advisories'], status)
        self.assertEqual(saved['status'], status['status'])
        return status['status'], [f['cve'] for f in status['findings']]

    def test_unreached_or_filtered_endpoints_keep_prior_kev_findings(self):
        offline = scan.finding('coverage', component='host_offline', host='scanner', ip=SCANNER, optional=False)
        filtered = scan.finding('coverage', component='advisory_recheck', ip=SCANNER, port=22, optional=True)
        for name, scanned in (('offline', ({}, [offline])), ('filtered', ({SCANNER: []}, [filtered]))):
            with self.subTest(name):
                self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 1)
                self.assertEqual(self.advisories_after(scanned), ('incomplete', ['CVE-2099-0001']))
        report = (self.out / 'latest.md').read_text()
        self.assertIn('saved advisory match could not be rechecked', report)

    def test_inconclusive_service_detection_keeps_prior_kev_findings(self):
        bare = scan.finding('service', ip=SCANNER, port=22, service='ssh')
        unversioned = scan.finding('service', ip=SCANNER, port=22, service='ssh', product='OpenSSH')
        for name, service in (('no product', bare), ('no version', unversioned)):
            with self.subTest(name):
                self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 1)
                self.assertEqual(self.advisories_after(({SCANNER: [22]}, [service])), ('incomplete', ['CVE-2099-0001']))
                self.assertIn('saved advisory match could not be rechecked', (self.out / 'latest.md').read_text())

    def test_closed_patched_or_replaced_endpoints_clear_prior_kev_findings(self):
        patched = scan.finding('service', ip=SCANNER, port=22, service='ssh', product='OpenSSH', version='9.9p1')
        replaced = scan.finding('service', ip=SCANNER, port=22, service='ssh', product='Dropbear sshd')
        for name, scanned in (('closed', ({SCANNER: []}, [])), ('patched', ({SCANNER: [22]}, [patched])),
                              ('replaced', ({SCANNER: [22]}, [replaced]))):
            with self.subTest(name):
                self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 1)
                self.assertEqual(self.advisories_after(scanned), ('ok', []))

    def test_unresolved_recheck_makes_an_unchanged_deep_scan_incomplete(self):
        del self.settings['tls_checks']
        self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 1)
        self.assertEqual(self.run_cli('--approve-baseline')[0], 0)
        state_path = self.out / 'state.json'
        state = json.loads(state_path.read_text())
        state['last_success']['deep'] = 1
        state_path.write_text(json.dumps(state))
        inconclusive = ({SCANNER: [22]}, [scan.finding('service', ip=SCANNER, port=22, service='ssh', product='OpenSSH')])
        with patch.object(cli, 'scan', return_value=inconclusive):
            code, raw = self.run_cli('scan', '--deep', '--json')
        document = json.loads(raw)
        self.assertEqual((code, document['status']), (2, 'incomplete'))
        self.assertIn(('advisory_recheck', SCANNER, 22),
                      {(f.get('component'), f.get('ip'), f.get('port')) for f in document['findings']})
        self.assertEqual(json.loads(state_path.read_text())['last_success']['deep'], 1)
        with patch.object(cli, 'scan', return_value=({SCANNER: [22]}, [])):
            self.assertEqual(self.run_cli('scan', '--deep', '--json')[0], 2)
        with patch.object(cli, 'scan', return_value=({SCANNER: [22]}, [dict(inconclusive[1][0], version='9.9p1')])):
            code, raw = self.run_cli('scan', '--deep', '--json')
        self.assertEqual((code, json.loads(raw)['status']), (0, 'clean'))
        self.assertGreater(json.loads(state_path.read_text())['last_success']['deep'], 1)

    def test_disabled_checks_open_nothing_and_leave_no_state(self):
        del self.settings['tls_checks'], self.settings['advisories']
        with patch.object(certs, 'read_file', side_effect=AssertionError('unexpected file read')):
            self.run_cli('scan', '--deep', '--json')
            status = json.loads(self.run_cli('status', '--json')[1])
        self.assertNotIn('tls_certificates', status)
        state = json.loads((self.out / 'state.json').read_text())
        self.assertFalse({'tls_certificates', 'advisories'} & state.keys())


if __name__ == '__main__':
    unittest.main()
