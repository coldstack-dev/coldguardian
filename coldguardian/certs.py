"""Read-only TLS certificate expiry checks for operator-listed PEM files and in-scope endpoints."""
import datetime
import ipaddress
import os
import re
import socket
import ssl
import stat
import time

from .exposure import NODE
from .scan import finding


MAX_PEM = 1024 * 1024
TIMEOUT = 5
DAY = 86400
PEM_BLOCK = re.compile(r'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----')
TIME_FORMATS = {0x17: (re.compile(r'[0-9]{12}Z'), '%Y%m%d%H%M%SZ'), 0x18: (re.compile(r'[0-9]{14}Z'), '%Y%m%d%H%M%SZ')}
FIELDS = {'files', 'endpoints', 'warning_days', 'critical_days'}


def validate(raw, hosts, lan):
    if not isinstance(raw, dict) or not raw.keys() <= FIELDS or not (raw.get('files') or raw.get('endpoints')):
        raise ValueError('tls_checks needs files or endpoints')
    warning, critical = raw.get('warning_days', 14), raw.get('critical_days', 3)
    if type(warning) is not int or type(critical) is not int or not 0 < critical < warning:
        raise ValueError('tls_checks needs whole days with 0 < critical_days < warning_days')
    files = raw.get('files', [])
    if not isinstance(files, list) or not all(
            isinstance(p, str) and p.startswith('/') and '\x00' not in p for p in files):
        raise ValueError('tls_checks files must be absolute paths')
    endpoints = raw.get('endpoints', [])
    if not isinstance(endpoints, list):
        raise ValueError('tls_checks endpoints must be a list')
    for entry in endpoints:
        if (not isinstance(entry, dict) or not {'host', 'port'} <= entry.keys() <= {'host', 'port', 'server_name'}
                or type(entry['port']) is not int or not 1 <= entry['port'] <= 65535
                or 'server_name' in entry and not (isinstance(entry['server_name'], str)
                                                   and len(entry['server_name']) <= 253
                                                   and NODE.fullmatch(entry['server_name']))):
            raise ValueError('tls_checks endpoints need host, port and an optional DNS server_name')
        endpoint_address(entry['host'], hosts, lan)
    return {'files': sorted(set(files)), 'endpoints': endpoints, 'warning_days': warning, 'critical_days': critical}


def endpoint_address(host, hosts, lan):
    if host in hosts:
        return hosts[host]
    try:
        if not isinstance(host, str) or '%' in host:
            raise ValueError
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError('tls_checks endpoint host must be an inventory name or an IP address') from None
    if not (ip.is_loopback or str(ip) in hosts.values() or ip in lan):
        raise ValueError('tls_checks endpoint must be loopback, in hosts or inside lan_cidr')
    return str(ip)


def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('not a regular file')
        raw = b''
        while len(raw) <= limit and (chunk := os.read(fd, limit + 1 - len(raw))):
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise ValueError('file too large')
    return raw


def tlv(data, offset):
    tag, length = data[offset], data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 4:
            raise ValueError('unsupported DER length')
        length = int.from_bytes(data[offset:offset + count], 'big')
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError('truncated DER')
    return tag, data[offset:end], end


def not_after(der):
    try:
        tag, certificate, end = tlv(der, 0)
        if tag != 0x30 or end != len(der):
            raise ValueError('not a certificate')
        tag, tbs, _ = tlv(certificate, 0)
        fields, offset = [], 0
        while offset < len(tbs):
            field_tag, value, offset = tlv(tbs, offset)
            fields.append((field_tag, value))
        if fields[0][0] == 0xa0:
            fields.pop(0)
        tag, validity = fields[3]
        _, _, offset = tlv(validity, 0)
        tag, value, end = tlv(validity, offset)
    except IndexError:
        raise ValueError('truncated certificate') from None
    if tag not in TIME_FORMATS or end != len(validity):
        raise ValueError('invalid certificate validity')
    pattern, layout = TIME_FORMATS[tag]
    text = value.decode('ascii')
    if not pattern.fullmatch(text):
        raise ValueError('invalid certificate time')
    if tag == 0x17:
        text = ('19' if text >= '50' else '20') + text
    return int(datetime.datetime.strptime(text, layout).replace(tzinfo=datetime.timezone.utc).timestamp())


def file_expiry(path):
    blocks = PEM_BLOCK.findall(read_file(path, MAX_PEM).decode('ascii'))
    if not blocks:
        raise ValueError('no certificate in file')
    return min(not_after(ssl.PEM_cert_to_DER_cert(block)) for block in blocks)


def endpoint_expiry(ip, port, server_name=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, port), timeout=TIMEOUT) as raw, \
            context.wrap_socket(raw, server_hostname=server_name) as connection:
        der = connection.getpeercert(binary_form=True)
    if not der:
        raise ValueError('no peer certificate')
    return not_after(der)


def collect(c, *, excluded=(), now=None):
    settings = c['tls_checks']
    now = int(time.time()) if now is None else now
    findings, complete = [], True
    checks = [({'path': path}, file_expiry, (path,)) for path in settings['files']]
    for entry in settings['endpoints']:
        ip = endpoint_address(entry['host'], c['hosts'], c['_lan'])
        fields = {'ip': ip, 'port': entry['port'], **({'server_name': entry['server_name']} if 'server_name' in entry else {})}
        checks.append((fields, endpoint_expiry, (ip, entry['port'], entry.get('server_name'))))
    for fields, read, args in checks:
        if fields.get('ip') in excluded:
            complete = False
            findings.append(finding('coverage', component='tls_certificates', **fields))
            continue
        try:
            expires = read(*args)
        except (OSError, ValueError, UnicodeError):
            complete = False
            findings.append(finding('coverage', component='tls_certificates', **fields))
            continue
        left = expires - now
        severity = ('expired' if left <= 0 else 'critical' if left < settings['critical_days'] * DAY
                    else 'warning' if left < settings['warning_days'] * DAY else None)
        if severity:
            stamp = datetime.datetime.fromtimestamp(expires, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            findings.append(finding('tls_expiry', severity=severity, days_left=left // DAY, not_after=stamp, **fields))
    return findings, 'ok' if complete else 'incomplete'
