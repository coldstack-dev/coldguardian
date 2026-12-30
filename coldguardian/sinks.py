"""Opt-in webhook, Slack and Discord alerts that carry finding metadata only."""
import hashlib
import http.client
import json
import socket
import threading
import time
from urllib.parse import urlsplit

from .endpoints import public_ip
from .levels import DEFAULT_LEVEL, LEVELS
from .notify import MAX_LINES, PAGED_TTL, notification_items


DEADLINE = 5
MIN_INTERVAL = 60
BATCH = {'webhook': 50, 'slack': MAX_LINES, 'discord': MAX_LINES}
LOOKUPS = threading.BoundedSemaphore(4)
FOOTER = 'Review locally with coldguardian explain FINDING_ID. Alert only; nothing was changed.'


def sink_id(sink):
    return sink['kind'] + ':' + hashlib.sha256(sink['url'].encode()).hexdigest()[:16]


def alert_list(items):
    return [{'events': sorted(item['page_events'] - {'hard_page'}) or ['hard_page'], 'count': item['count'],
             **({'fleet_host': item['fleet_host']} if 'fleet_host' in item else {}),
             **({'finding_id': item['finding_id']} if 'finding_id' in item else {})}
            for item in items]


def payload(kind, mode, alerts=(), held=0, *, footer=FOOTER):
    if mode == 'test':
        title, text = 'Coldguardian test', 'Coldguardian test alert. Alert-only monitoring; nothing was changed.'
    else:
        title = 'Coldguardian: new on your network'
        lines = [', '.join(a['events']) + (' x' + str(a['count']) if a['count'] > 1 else '')
                 + (' on ' + a['fleet_host'] if 'fleet_host' in a else '')
                 + (' (' + a['finding_id'] + ')' if 'finding_id' in a else '') for a in alerts]
        if held:
            lines.append('+' + str(held) + ' more in the local report.')
        text = '\n'.join(lines + [footer])
    if kind == 'slack':
        return {'text': title + '\n' + text}
    if kind == 'discord':
        return {'content': (title + '\n' + text)[:2000], 'allowed_mentions': {'parse': []}}
    return {'source': 'coldguardian', 'schema_version': 1, 'mode': mode, 'title': title, 'text': text,
            'alerts': list(alerts)}


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def resolve(host, port, deadline):
    if not LOOKUPS.acquire(blocking=False):
        raise TimeoutError
    answer = []

    def lookup():
        try:
            answer.append([info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)])
        except (OSError, UnicodeError, ValueError):
            answer.append([])
        finally:
            LOOKUPS.release()

    worker = threading.Thread(target=lookup, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        LOOKUPS.release()
        raise
    worker.join(remaining(deadline))
    if not answer:
        raise TimeoutError
    return answer[0]


def safe(addresses, allow_private):
    try:
        return bool(addresses) and (allow_private or all(public_ip(a) for a in addresses))
    except ValueError:
        return False


def open_socket(connection):
    connection.sock = socket.create_connection((connection.address, connection.port), remaining(connection.deadline))
    connection.sock.settimeout(remaining(connection.deadline))


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, address, deadline):
        super().__init__(host, port)
        self.address, self.deadline = address, deadline

    def connect(self):
        open_socket(self)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, deadline):
        super().__init__(host, port)
        self.address, self.deadline = address, deadline

    def connect(self):
        open_socket(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host, do_handshake_on_connect=False)
        self.sock.settimeout(remaining(self.deadline))
        self.sock.do_handshake()
        self.sock.settimeout(remaining(self.deadline))


def failed(error_type):
    return {'status': 'failed', 'error_type': error_type}


def post(sink, body):
    deadline = time.monotonic() + DEADLINE
    parts = urlsplit(sink['url'])
    https = parts.scheme == 'https'
    port = parts.port or (443 if https else 80)
    try:
        addresses = resolve(parts.hostname, port, deadline)
    except TimeoutError:
        return failed('TimeoutError')
    except RuntimeError:
        return failed('TransportError')
    if not safe(addresses, sink.get('allow_private_http', False)):
        return failed('UnsafeDestination')
    connection, expired = None, threading.Event()

    def expire():
        expired.set()
        sock = getattr(connection, 'sock', None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    watchdog = threading.Timer(max(deadline - time.monotonic(), 0), expire)
    try:
        watchdog.start()
        connection = (PinnedHTTPSConnection if https else PinnedHTTPConnection)(parts.hostname, port, addresses[0], deadline)
        connection.request('POST', parts.path + ('?' + parts.query if parts.query else ''), json.dumps(body).encode(),
                           {'Content-Type': 'application/json', 'User-Agent': 'coldguardian'})
        status = connection.getresponse().status
    except Exception as problem:
        return failed('TimeoutError' if expired.is_set() or isinstance(problem, TimeoutError) else 'TransportError')
    finally:
        watchdog.cancel()
        if connection is not None:
            connection.close()
    return {'status': 'accepted'} if 200 <= status < 300 else failed('HTTPError')


def deliver(state, findings, sinks, now=None, *, level=DEFAULT_LEVEL, approvals=(), stamp=None):
    if not sinks:
        return {'status': 'disabled'}
    now = int(time.time()) if now is None else now
    allowed = LEVELS[level].page_events | {'hard_page'}
    pages = {key: item for key, item in sorted(notification_items(findings, approvals, stamp=stamp).items())
             if item['page_events'] & allowed}
    saved = state.get('alert_sinks')
    saved = saved if isinstance(saved, dict) else {}
    kept, outcomes = {}, []
    for sink in sinks:
        key = sink_id(sink)
        entry = saved.get(key) if isinstance(saved.get(key), dict) else {}
        sent = entry.get('sent') if isinstance(entry.get('sent'), dict) else {}
        sent = {k: t for k, t in sent.items() if isinstance(k, str) and type(t) is int and 0 <= now - t < PAGED_TTL}
        last = entry.get('last_at') if type(entry.get('last_at')) is int else None
        fresh = {k: v for k, v in pages.items() if k not in sent}
        if fresh and (last is None or not 0 <= now - last < MIN_INTERVAL):
            batch = dict(list(fresh.items())[:BATCH[sink['kind']]])
            outcome = post(sink, payload(sink['kind'], 'alert', alert_list(batch.values()), len(fresh) - len(batch)))
            outcomes.append(outcome)
            if outcome['status'] == 'accepted':
                sent.update(dict.fromkeys(batch, now))
                last = now
        kept[key] = {'sent': sent, **({'last_at': last} if last is not None else {})}
    state['alert_sinks'] = kept
    return (next((o for o in outcomes if o['status'] == 'failed'), None)
            or next(iter(outcomes), None) or {'status': 'quiet'})


def test(sinks, dry_run=False):
    results = []
    for sink in sinks:
        body = payload(sink['kind'], 'test')
        result = {'kind': sink['kind'], 'host': urlsplit(sink['url']).hostname}
        result.update({'status': 'dry_run', 'payload': body} if dry_run else post(sink, body))
        results.append(result)
    return results
