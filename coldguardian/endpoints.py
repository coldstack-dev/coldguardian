import ipaddress
import re
from urllib.parse import urlsplit

from .scope import private_address, usable_address


HOST_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')


def fleet_hosts(value):
    if not isinstance(value, dict) or not all(
        isinstance(name, str) and HOST_NAME.fullmatch(name)
        and isinstance(host, str) and HOST_NAME.fullmatch(host)
        for name, host in value.items()
    ):
        raise ValueError('fleet_hosts must map host labels to SSH aliases (1 to 63 letters, digits, dots, underscores or hyphens, starting with a letter or digit)')
    return value


def valid_topic(topic):
    return isinstance(topic, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', topic) is not None


def validate_ntfy(target):
    if not isinstance(target, dict) or set(target) not in ({'server', 'topic'}, {'server', 'topic', 'detail'}) or not valid_topic(target['topic']):
        raise ValueError('ntfy needs a server URL and a topic of 1–64 letters, digits, underscores, or hyphens')
    if target.get('detail', 'full') not in ('full', 'blank'):
        raise ValueError('ntfy detail must be full or blank')
    server = target['server']
    try:
        if not isinstance(server, str) or not server.isascii() or re.search(r'[\s\x00-\x1f\x7f\\?#]', server):
            raise ValueError
        parsed = urlsplit(server)
        authority = r'(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(?::[0-9]+)?'
        if (parsed.scheme not in ('http', 'https') or not re.fullmatch(authority, parsed.netloc)
                or parsed.port == 0):
            raise ValueError
    except ValueError:
        raise ValueError('ntfy server must be an HTTP(S) URL without credentials, a query, or a fragment') from None
    return dict(target, server=server.rstrip('/'))


SINK_KINDS = {
    'webhook': (None, '/'),
    'slack': ({'hooks.slack.com'}, '/services/'),
    'discord': ({'discord.com', 'discordapp.com'}, '/api/webhooks/'),
}


def public_ip(address):
    ip = ipaddress.ip_address(address.split('%')[0])
    ip = getattr(ip, 'ipv4_mapped', None) or ip
    return ip.is_global and not getattr(ip, 'is_site_local', False)


def validate_sink(sink):
    if (not isinstance(sink, dict) or sink.get('kind') not in SINK_KINDS or 'url' not in sink
            or not set(sink) <= {'kind', 'url', 'allow_private_http'}):
        raise ValueError('each alert sink needs a kind (webhook, slack or discord) and a url')
    private = sink.get('allow_private_http', False)
    if type(private) is not bool or (private and sink['kind'] != 'webhook'):
        raise ValueError('allow_private_http must be true or false and applies only to webhook sinks')
    hosts, prefix = SINK_KINDS[sink['kind']]
    url = sink['url']
    try:
        if (not isinstance(url, str) or len(url) > 2048 or not url.isascii()
                or re.search(r'[\s\x00-\x1f\x7f\\#]', url)):
            raise ValueError
        parts = urlsplit(url)
        authority = r'(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(?::[0-9]+)?'
        if (not re.fullmatch(authority, parts.netloc) or parts.port == 0 or not parts.hostname
                or not parts.path.startswith(prefix)
                or parts.scheme not in (('http', 'https') if private else ('https',))):
            raise ValueError
        host = parts.hostname.rstrip('.').lower()
        if hosts is not None and (host not in hosts or parts.port is not None or parts.query):
            raise ValueError
        if not private:
            if host == 'localhost' or host.endswith('.localhost'):
                raise ValueError
            try:
                literal = ipaddress.ip_address(host)
            except ValueError:
                literal = None
            if literal is not None and not public_ip(str(literal)):
                raise ValueError
    except ValueError:
        raise ValueError(f"{sink['kind']} alert sink url must be an HTTPS URL to a public host without "
                         'credentials or a fragment; Slack and Discord need their official webhook URLs') from None
    return {'kind': sink['kind'], 'url': url, **({'allow_private_http': True} if private else {})}


def validate_sinks(sinks):
    if not isinstance(sinks, list):
        raise ValueError('alerts must be a list of alert sinks')
    result = [validate_sink(sink) for sink in sinks]
    if len({sink['url'] for sink in result}) != len(result):
        raise ValueError('alert sink urls must be unique')
    return result


def upnp_endpoint(settings, lan):
    if not isinstance(settings, dict) or set(settings) - {'control_url', 'service'}:
        raise ValueError('upnp requires a router control_url')
    url = settings.get('control_url')
    if not isinstance(url, str) or not re.fullmatch(r'http://[0-9.]+(?::[0-9]+)?/[A-Za-z0-9._~/%-]+', url):
        raise ValueError('upnp control_url must be a LAN IPv4 HTTP URL with a control path')
    parts = urlsplit(url)
    if parts.port == 0 or not usable_address(private_address(parts.hostname, 'upnp'), lan):
        raise ValueError('upnp router must be in lan_cidr')
    service = settings.get('service', 'WANIPConnection:1')
    if service not in ('WANIPConnection:1', 'WANIPConnection:2', 'WANPPPConnection:1'):
        raise ValueError('invalid UPnP WAN connection service')
    return parts, 'urn:schemas-upnp-org:service:' + service
