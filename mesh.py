import socket, logging
import routing, identity, limits, ssl
from pathlib import Path

VERSION = "1.0.0"
import os, time, sqlite3, threading, secrets, socketserver, struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import Request, urlopen
from dnslib import DNSRecord, RCODE, QTYPE, CLASS
from dnslib.server import DNSServer, DNSLogger, DNSHandler

env = os.environ.get
trust = identity.Trust(
    env("IDENTITY_DIR", "/data/identity"), env("TRUST_DIR", "/trust")
)
health = limits.Health()
rate = limits.Rate()
port = int(env("DNS_PORT", "53056"))
peer_port = int(env("PEER_PORT", "53054"))
peers = sorted(set(env("PEERS", "").replace(",", " ").split()))
if len(peers) > 32:
    raise SystemExit("At most 32 static peers")
if not set(peers) <= trust.by_host.keys():
    raise SystemExit("Each PEERS entry needs a matching trust/IP_PORT.crt. See README.")
upstream = env("DOH", "https://cloudflare-dns.com/dns-query")
mode = env("CACHE_MODE", "selective")
fanout = int(env("FANOUT", "2"))
if mode not in ("full", "selective") or not 1 <= fanout <= 8:
    raise SystemExit("Expected CACHE_MODE=full|selective and FANOUT=1..8")
summaries = {}
stale = int(env("STALE_SECONDS", "0"))
db = sqlite3.connect(env("DB", "/data/cache.db"), check_same_thread=False)
lock = threading.Lock()
db.execute(
    "CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY AUTOINCREMENT,k TEXT UNIQUE,expires INTEGER,wire BLOB)"
)
with db:
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='cache'").fetchone():
        db.execute(
            "INSERT OR IGNORE INTO records(k,expires,wire) SELECT k,expires,wire FROM cache"
        )
        db.execute("ALTER TABLE cache RENAME TO legacy_cache")
INSERT = """INSERT OR REPLACE INTO records(k,expires,wire)
SELECT k,expires,wire FROM (SELECT ? AS k, ? AS expires, ? AS wire) AS incoming
WHERE NOT EXISTS (SELECT 1 FROM records old WHERE old.k=incoming.k AND old.expires>=incoming.expires)"""

pool = ThreadPoolExecutor(16)
types = {
    "A",
    "AAAA",
    "MX",
    "TXT",
    "CNAME",
    "NS",
    "SRV",
    "PTR",
    "CAA",
    "SOA",
    "RRSIG",
    "DNSKEY",
    "DS",
    "NSEC",
    "NSEC3",
    "HTTPS",
    "SVCB",
}


def valid(q):
    return (
        not q.header.qr
        and not q.header.opcode
        and len(q.questions) == 1
        and q.q.qclass == CLASS.IN
        and QTYPE.get(q.q.qtype) in types
    )


def error(q, code):
    r = q.reply(aa=0)
    r.header.rcode = code
    r.header.ad = 0
    return r


def lookup(q, key, grace=0):
    with lock:
        row = db.execute(
            "SELECT expires,wire FROM records WHERE k=?", (key,)
        ).fetchone()
    if row:
        ttl = row[0] - int(time.time())
        if ttl > 0 or (grace and ttl > -grace):
            r = DNSRecord.parse(row[1])
            for rr in r.rr:
                rr.ttl = ttl if ttl > 0 else 1
            return r


def cache_key(q):
    return "v1tls:" + str(q.q.qname).lower() + "/" + str(q.q.qtype)


def positive(r):
    return (
        not r.header.rcode
        and not r.header.tc
        and r.rr
        and all(QTYPE.get(rr.rtype) in types for rr in r.rr)
    )


def lifetime(r):
    return min([86400] + [rr.ttl for rr in r.rr])


def trim():
    db.execute(
        "DELETE FROM records WHERE seq IN (SELECT seq FROM records ORDER BY seq DESC LIMIT -1 OFFSET 20000)"
    )


def save(key, r, started):
    ttl = lifetime(r)
    if ttl:
        with lock, db:
            db.execute(INSERT, (key, started + ttl, r.pack()))
            if db.total_changes % 128 == 0:
                trim()


def fetch(source, wire):
    if source == "doh":
        req = Request(
            upstream,
            data=wire,
            headers={
                "Accept": "application/dns-message",
                "Content-Type": "application/dns-message",
            },
        )
        with urlopen(req, timeout=2) as res:
            return res.read(65535)

    host, p = source.rsplit(":", 1)
    if source not in trust.by_host:
        raise ValueError("unapproved address")
    with socket.create_connection((host, int(p)), timeout=2) as sock:
        try:
            with trust.client.wrap_socket(sock) as channel:
                trust.check(channel, source)
                channel.sendall(frame(wire))
                with channel.makefile("rb") as f:
                    data = receive(f)
                return data
        except ssl.SSLError:
            inc("tls_errors_total")
            raise


def request_peer(source, wire):
    try:
        result = fetch(source, wire)
        if source != "doh":
            health.report(source, True)
        return result
    except Exception:
        if source != "doh":
            health.report(source, False)
        raise


def available():
    return [h for h in neighbors() if health.ready(h)]


def frame(data):
    return struct.pack("!I", len(data)) + data


def receive(f):
    (n,) = struct.unpack("!I", f.read(4))
    if not 0 < n <= MAX_FRAME:
        raise ValueError("bad frame")
    data = f.read(n)
    if len(data) != n:
        raise ValueError("short frame")
    return data


def resolve(q, remote=False, refreshing=False):
    if not valid(q):
        return error(q, RCODE.NOTIMP)
    key = cache_key(q)
    if not refreshing:
        inc("queries_total")
        track(key)
    r = None if refreshing else lookup(q, key)
    if r:
        inc("hits_total")
        # Unbound absorbs repeat queries. Its own near-expiry prefetch
        # reaches us as a late hit, even for heavily used names.
        if not remote and threshold and upstream != "off" and lifetime(r) <= 30:
            with guard:
                hot[key] = (threshold, time.monotonic())
    source = "cache"
    if not r:
        # Never forward a peer request to another peer, or export stale data.
        local = ["doh"] if upstream != "off" else []
        if remote or refreshing:
            waves = [local]
        elif mode == "full":
            waves = [available() + local]
        else:
            with guard:
                inventory = summaries.copy()
            waves = routing.plan(key, available(), inventory, fanout, bool(local))
        clean = DNSRecord(q=q.q)
        clean.header.rd = 1
        clean.header.cd = 1
        clean.add_ar(EDNS0(flags="do", udp_len=4096))
        wire = bytes(clean.pack())
        started = int(time.time())
        negative = None
        for wave, sources in enumerate(waves):
            if not sources:
                continue
            if wave:
                inc("fallback_total")
            inc("peer_requests_total", sum(h != "doh" for h in sources))
            jobs = {pool.submit(request_peer, s, wire): s for s in sources}
            for job in as_completed(jobs):
                try:
                    ans = DNSRecord.parse(job.result())
                    if (
                        not ans.header.qr
                        or ans.header.tc
                        or ans.questions != clean.questions
                        or ans.header.id != clean.header.id
                    ):
                        continue
                    ans.ar = []

                    ans.header.ad = ans.header.aa = 0
                    ans.header.ra = 1
                    if ans.header.rcode == RCODE.NXDOMAIN or (
                        not ans.header.rcode and not ans.rr
                    ):
                        negative = ans
                    elif not ans.header.rcode:
                        # Repack only supported records.
                        if any(QTYPE.get(rr.rtype) not in types for rr in ans.rr):
                            continue
                        ans.auth = []
                        save(key, ans, started)
                        r, source = ans, jobs[job]
                        break
                except Exception as exc:
                    print("fetch", jobs[job], str(exc), flush=True)
            for job in jobs:
                job.cancel()
            if r or negative is not None:
                break
        if not r and negative:
            r, source = negative, "negative"
        if not r and not remote and not refreshing and stale:
            r, source = lookup(q, key, stale), "stale"
        if not r:
            inc("failures_total")
            return error(q, RCODE.SERVFAIL)
    r.header.id = q.header.id
    r.questions = q.questions
    r.header.rd = q.header.rd
    log.debug("source=%s remote=%s", source, remote)
    return r


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(5)
            with trust.server.wrap_socket(self.request, server_side=True) as channel:
                host = trust.check(channel)
                if not rate.admit(host):
                    inc("limited_total")
                    return
                with channel.makefile("rb") as stream:
                    payload = receive(stream)
                channel.sendall(frame(self.reply(payload)))
        except ssl.SSLError:
            inc("tls_errors_total")
        except Exception:
            inc("protocol_errors_total")

    def reply(self, payload):
        if payload == routing.INVENTORY:
            wire = inventory_packet()
        elif payload == PEX:
            with guard:
                reachable = {h for h, v in state.items() if v.get("ok")}
            wire = json.dumps(
                [h for h in neighbors() if h in reachable or h in peers][:64]
            ).encode()
        elif payload.startswith(SYNC) and len(payload) == len(SYNC) + 24:
            wire = batch(payload[len(SYNC) :])
        elif len(payload) <= 65535:
            wire = bytes(resolve(DNSRecord.parse(payload), True).pack())
        else:
            raise ValueError("oversized query")
        return wire


class Resolver:
    def resolve(self, request, handler):
        return resolve(request)


class Handler(DNSHandler):
    udplen = 512

    def setup(self):
        self.request.settimeout(5) if self.server.socket_type == 1 else None
        super().setup()


log = logging.getLogger("mesh")
bind = env("PEER_BIND", "127.0.0.1")
broadcast = env("DISCOVERY_ADDR", "")
udp_port = int(env("DISCOVERY_PORT", "53055"))
interval = max(1, int(env("SYNC_SECONDS", "30")))
epoch = secrets.token_bytes(16)
discovered = {}
peer_lock = threading.Lock()
wake = threading.Event()
SYNC = b"MESH-SYNC-1"
HELLO = b"MESH-HELLO-1"
MAX_FRAME = 262144


from collections import Counter
import ipaddress, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dnslib import EDNS0

PEX = b"MESH-PEERS-1"
nets = [
    ipaddress.IPv4Network(x.strip(), strict=False)
    for x in env("PEER_CIDRS", "").split(",")
    if x.strip()
]
allowed_ports = {int(x) for x in env("PEX_PORTS", str(peer_port)).split(",")}
stats = Counter(
    dict.fromkeys(
        "queries_total hits_total failures_total imported_total sync_errors_total prefetch_total prefetch_errors_total inventory_bytes_total fallback_total peer_requests_total tls_errors_total limited_total protocol_errors_total".split(),
        0,
    )
)
state = {}
hot = {}
guard = threading.Lock()
threshold = int(env("PREFETCH_HITS", "3"))


def inc(name, n=1):
    with guard:
        stats[name] += n


def exchange(host):
    data = json.loads(fetch(host, PEX))
    if not isinstance(data, list) or len(data) > 64:
        raise ValueError("invalid peer list")
    for item in data:
        try:
            ip, p = item.rsplit(":", 1)
            address = ipaddress.IPv4Address(ip)
            if (
                item not in trust.by_host
                or item in peers
                or item == f"{bind}:{peer_port}"
                or int(p) not in allowed_ports
                or not any(address in net for net in nets)
            ):
                continue
        except (ValueError, AttributeError):
            continue
        with peer_lock:
            if len(discovered) < 32 or item in discovered:
                if item not in discovered:
                    wake.set()
                discovered[item] = time.monotonic()


def track(key):
    if threshold <= 0 or upstream == "off":
        return
    with guard:
        now = time.monotonic()
        hits, last = hot.get(key, (0, 0))
        if key not in hot and len(hot) >= 2048:
            hot.pop(next(iter(hot)))
        hot[key] = ((hits if now - last < 300 else 0) + 1, now)


def refresh():
    while True:
        time.sleep(2)
        with guard:
            keys = [
                k
                for k, (n, last) in hot.items()
                if n >= threshold and time.monotonic() - last < 300
            ]
        for key in keys:
            try:
                with lock:
                    row = db.execute(
                        "SELECT expires,wire FROM records WHERE k=?", (key,)
                    ).fetchone()
                if not row:
                    continue
                expires, wire = row
                original = DNSRecord.parse(wire)
                if (
                    not 0
                    < expires - time.time()
                    <= min(60, max(3, lifetime(original) * 0.2))
                ):
                    continue
                with guard:
                    hot.pop(key, None)
                ans = resolve(DNSRecord(q=original.q), refreshing=True)
                inc("prefetch_total" if positive(ans) else "prefetch_errors_total")
            except Exception:
                inc("prefetch_errors_total")
                log.exception("prefetch failed")


class Admin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host", "").split(":")[0] not in ("127.0.0.1", "localhost"):
            return self.send_error(403)
        hosts = neighbors()
        with guard:
            counts = dict(stats)
            details = [
                dict(
                    address=h,
                    static=h in peers,
                    id=identity.fingerprint(trust.by_host[h]),
                    **health.status(h),
                    **state.get(h, {}),
                )
                for h in hosts
            ]
        with lock:
            counts["fresh_records"] = db.execute(
                "SELECT count(*) FROM records WHERE expires>? AND k LIKE 'v1tls:%'",
                (int(time.time()),),
            ).fetchone()[0]
        counts["peers"] = len(hosts)
        if self.path == "/":
            mime = "text/html; charset=utf-8"
            body = Path(__file__).with_name("dashboard.html").read_bytes()
        elif self.path == "/healthz":
            mime = "text/plain"
            body = b"ok"
        elif self.path == "/metrics":
            mime = "text/plain; version=0.0.4"
            body = "".join(f"meshdns_{k} {v}\n" for k, v in counts.items()).encode()
        elif self.path in ("/v1/status", "/v1/peers"):
            mime = "application/json"
            body = json.dumps(
                details
                if self.path.endswith("peers")
                else dict(
                    version=VERSION,
                    node_id=trust.id,
                    certificate_expires=trust.expires,
                    trusted=len(trust.by_host),
                    cache_mode=mode,
                    fanout=fanout,
                    metrics=counts,
                    peers=details,
                )
            ).encode()
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
        )
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def neighbors():
    with peer_lock:
        for host, t in list(discovered.items()):
            if time.monotonic() - t > max(35, interval * 3):
                del discovered[host]
        return sorted(set(peers).union(discovered))


def announce():
    first = True
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((bind, 0))
        while True:
            body = HELLO + epoch + struct.pack("!QH", int(time.time()), peer_port)
            try:
                s.sendto(body + trust.private.sign(body), (broadcast, udp_port))
            except OSError as exc:
                log.warning("announce: %s", exc)
            time.sleep(1 if first else 10)
            first = False


def listen(s):
    while True:
        packet, addr = s.recvfrom(1024)
        body = packet[:-64]
        if (
            len(body) != len(HELLO) + 26
            or not body.startswith(HELLO)
            or body[len(HELLO) : -10] == epoch
        ):
            continue
        ts, p = struct.unpack("!QH", body[-10:])
        if not p or abs(time.time() - ts) > 30:
            continue
        host = f"{addr[0]}:{p}"
        if host not in trust.by_host:
            continue
        try:
            trust.by_host[host].public_key().verify(packet[-64:], body)
        except Exception:
            continue
        with peer_lock:
            if host not in discovered:
                if len(discovered) >= 32:
                    continue
                print("discovered", host, flush=True)
                wake.set()
            discovered[host] = time.monotonic()


def batch(request):
    # A new process epoch invalidates cursors after restore or restart.
    previous, after = struct.unpack("!16sQ", request)
    if previous != epoch:
        after = 0
    with lock:
        rows = db.execute(
            "SELECT seq,expires,wire FROM records WHERE seq>? AND expires>? AND k LIKE 'v1tls:%' ORDER BY seq LIMIT 64",
            (after, int(time.time())),
        ).fetchall()
    data = bytearray()
    for seq, expires, wire in rows:
        if len(data) + len(wire) > 200000:
            break
        data.extend(struct.pack("!QI", expires, len(wire)))
        data.extend(wire)
        after = seq
    return struct.pack("!16sQ", epoch, after) + data


def import_page(data):
    now = int(time.time())
    updates = []
    while data:
        if len(updates) >= 64:
            raise ValueError("too many records")
        expires, n = struct.unpack("!QI", data[:12])
        if n > 65535 or len(data) < 12 + n:
            raise ValueError("bad record size")
        r = DNSRecord.parse(data[12 : 12 + n])
        data = data[12 + n :]
        if expires <= now:
            continue
        if (
            not r.header.qr
            or not positive(r)
            or not valid(DNSRecord(q=r.q))
            or len(r.questions) != 1
        ):
            raise ValueError("invalid record")
        r.ar = []
        r.auth = []
        r.header.ad = r.header.aa = 0
        updates.append((cache_key(r), min(expires, now + lifetime(r)), bytes(r.pack())))
    with lock, db:
        before = db.total_changes
        db.executemany(INSERT, updates)
        changed = db.total_changes - before
        trim()
    return changed


inventory_lock = threading.Lock()
cached_packet = None


def inventory_packet():
    global cached_packet
    with inventory_lock:
        now = time.monotonic()
        if cached_packet and now - cached_packet[0] < 1:
            return cached_packet[1]
        with lock:
            rows = db.execute(
                "SELECT k FROM records WHERE expires>? AND k LIKE 'v1tls:%' ORDER BY seq DESC LIMIT ?",
                (int(time.time()), routing.MAX_KEYS),
            ).fetchall()
        packet = routing.build([k for k, in rows], upstream != "off")
        cached_packet = (now, packet)
        return packet


def pull_summary(host):
    data = fetch(host, routing.INVENTORY)
    info = routing.decode(data)
    inc("inventory_bytes_total", len(data))
    with guard:
        summaries[host] = info
        state[host] = dict(
            last_success=int(time.time()),
            ok=True,
            syncing=False,
            keys=info[1],
            has_upstream=info[0],
            bytes=len(data),
        )
    if nets:
        exchange(host)


def synchronize():
    initialized = set()
    cursors = {}
    while True:
        wake.clear()
        targets = neighbors()
        cursors = {p: c for p, c in cursors.items() if p in targets}
        # Round-robin pages keep a large bootstrap from starving other peers.
        with guard:
            for h in list(state):
                if h not in targets:
                    del state[h]
                    summaries.pop(h, None)
        pending = targets
        for _ in range(512):
            again = []
            for host in pending:
                cursor = cursors.get(host, bytes(24))
                try:
                    if not health.ready(host):
                        continue
                    if mode == "selective":
                        pull_summary(host)
                        health.report(host, True)
                        continue
                    page = fetch(host, SYNC + cursor)
                    if len(page) < 24:
                        raise ValueError("short page")
                    if (
                        len(page) > 24
                        and cursor[:16] == page[:16]
                        and page[16:24] <= cursor[16:24]
                    ):
                        raise ValueError("sync cursor did not advance")
                    count = import_page(page[24:])
                    inc("imported_total", count)
                    with guard:
                        state[host] = dict(
                            last_success=int(time.time()),
                            cursor=int.from_bytes(page[16:24], "big"),
                            syncing=len(page) > 24,
                            ok=True,
                        )
                    if len(page) == 24 and nets:
                        exchange(host)
                    health.report(host, True)
                    cursors[host] = page[:24]
                    if len(page) > 24:
                        again.append(host)
                    if count or host not in initialized:
                        print("sync", host, "imported", count, flush=True)
                        initialized.add(host)
                except Exception as exc:
                    health.report(host, False)
                    inc("sync_errors_total")
                    with guard:
                        summaries.pop(host, None)
                        state.setdefault(host, {}).update(ok=False, syncing=False)
                    log.warning("sync %s: %s", host, exc)
            if not again:
                break
            pending = again
        wake.wait(interval)


def start_mesh():
    api = ThreadingHTTPServer(("127.0.0.1", int(env("API_PORT", "53057"))), Admin)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    threading.Thread(target=refresh, daemon=True).start()
    if broadcast:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", udp_port))
        threading.Thread(target=listen, args=(s,), daemon=True).start()
        threading.Thread(target=announce, daemon=True).start()
    threading.Thread(target=synchronize, daemon=True).start()


if __name__ == "__main__":
    with limits.PeerServer((bind, peer_port), Peer) as server:
        for tcp in (False, True):
            DNSServer(
                Resolver(),
                address="127.0.0.1",
                port=port,
                tcp=tcp,
                handler=Handler,
                logger=DNSLogger("error"),
            ).start_thread()
        print("DNS", port, "peer TCP", peer_port, "peers", peers, flush=True)
        start_mesh()
        server.serve_forever()
