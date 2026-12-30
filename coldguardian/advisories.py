"""Match observed service products against an operator-supplied offline KEV-style catalog."""
import json
import re

from .certs import read_file
from .model import unique_object
from .scan import finding


MAX_CATALOG = 16 * 1024 * 1024
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,7}')
TEXT = re.compile(r'[^\x00-\x1f\x7f]{1,200}')


def validate(path):
    if not isinstance(path, str) or not path.startswith('/') or '\x00' in path:
        raise ValueError('advisories must be an absolute path to a local catalog')
    return path


def text(value):
    return isinstance(value, str) and TEXT.fullmatch(value) is not None


def load(path):
    catalog = json.loads(read_file(path, MAX_CATALOG).decode('utf-8'), object_pairs_hook=unique_object)
    entries = catalog.get('vulnerabilities') if isinstance(catalog, dict) else None
    if not isinstance(entries, list):
        raise ValueError('catalog needs a vulnerabilities list')
    index = {}
    for entry in entries:
        if not (isinstance(entry, dict) and isinstance(entry.get('cveID'), str) and CVE.fullmatch(entry['cveID'])
                and text(entry.get('product'))
                and ('versions' not in entry or isinstance(entry['versions'], list) and entry['versions']
                     and all(map(text, entry['versions'])))):
            raise ValueError('invalid catalog entry')
        index.setdefault(entry['product'].casefold(), []).append((entry['cveID'], entry.get('versions')))
    return index


def kev_finding(ip, port, product, version, **fields):
    return finding('kev_match', ip=ip, port=port, product=product, **({'version': version} if version else {}), **fields)


def matches(index, services):
    found, leads = {}, {}
    for service in services:
        product, version = service.get('product'), service.get('version', '')
        endpoint = (service['ip'], service['port'])
        for cve, versions in index.get(product.casefold() if product else None, ()):
            if versions is None:
                leads.setdefault(endpoint, (product, version, set()))[2].add(cve)
            elif any(version == v or version.startswith(v + ' ') for v in versions):
                found.setdefault(endpoint + (cve,), kev_finding(*endpoint, product, version, cve=cve, match='version'))
    for endpoint, (product, version, cves) in leads.items():
        found[endpoint + ('',)] = kev_finding(*endpoint, product, version, cve=min(cves), match='product', count=len(cves))
    return [found[key] for key in sorted(found)]


def resolved(previous, services, snapshot, unchecked):
    ip, port = previous.get('ip'), previous.get('port')
    if ip not in snapshot or (ip, port) in unchecked:
        return False
    if port not in snapshot[ip]:
        return True
    service = services.get((ip, port), {})
    if not service.get('product'):
        return False
    if service['product'].casefold() != previous.get('product', '').casefold():
        return True
    return previous.get('match') == 'product' or bool(service.get('version'))


def unresolved(previous, services, snapshot, unchecked):
    observed = {(s['ip'], s['port']): s for s in services}
    return [f for f in previous if not resolved(f, observed, snapshot, unchecked)]


def collect(path, services):
    try:
        index = load(path)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return [finding('coverage', component='advisory_catalog')], 'incomplete'
    return matches(index, services), 'ok'
