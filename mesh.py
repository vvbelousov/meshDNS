import socket, logging
import os, time, sqlite3, threading, secrets, hmac, socketserver, struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import Request, urlopen
from dnslib import DNSRecord, RCODE, QTYPE, CLASS
from dnslib.server import DNSServer, DNSLogger, DNSHandler

env = os.environ.get
secret = env("MESH_KEY", "").encode()
if len(secret) < 32:
    raise SystemExit("Set MESH_KEY (32+ characters)")
port = int(env("DNS_PORT", "53053"))
peer_port = int(env("PEER_PORT", "53054"))
peers = env("PEERS", "").replace(",", " ").split()
upstream = env("DOH", "https://cloudflare-dns.com/dns-query")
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
types = {"A", "AAAA", "MX", "TXT", "CNAME", "NS", "SRV", "PTR", "CAA", "SOA"}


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
    return str(q.q.qname).lower() + "/" + str(q.q.qtype)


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
    token = secrets.token_bytes(32)
    with socket.create_connection((host, int(p)), timeout=2) as sock:
        packet = token + wire
        sock.sendall(frame(packet + mac(b"Q" + packet)))
        with sock.makefile("rb") as f:
            data = receive(f)
        if not hmac.compare_digest(data[-32:], mac(b"R" + token + data[:-32])):
            raise ValueError("bad peer signature")
        return data[:-32]


def mac(data):
    return hmac.digest(secret, data, "sha256")


def frame(data):
    return struct.pack("!I", len(data)) + data


def receive(f):
    n = int.from_bytes(f.read(4), "big")
    if not 32 < n <= MAX_FRAME:
        raise ValueError("bad frame")
    data = f.read(n)
    if len(data) != n:
        raise ValueError("short frame")
    return data


def resolve(q, remote=False):
    if not valid(q):
        return error(q, RCODE.NOTIMP)
    key = cache_key(q)
    r = lookup(q, key)
    source = "cache"
    if not r:
        # Never forward a peer request to another peer, or export stale data.
        sources = ([] if remote else neighbors()) + (
            [] if upstream == "off" else ["doh"]
        )
        clean = DNSRecord(q=q.q)
        clean.header.rd = 1
        wire = bytes(clean.pack())
        started = int(time.time())
        jobs = {pool.submit(fetch, s, wire): s for s in sources}
        negative = None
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
                ans.auth = []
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
                    save(key, ans, started)
                    r, source = ans, jobs[job]
                    break
            except Exception as exc:
                print("fetch", jobs[job], str(exc), flush=True)
        for job in jobs:
            job.cancel()
        if not r and negative:
            r, source = negative, "negative"
        if not r and not remote and stale:
            r, source = lookup(q, key, stale), "stale"
        if not r:
            return error(q, RCODE.SERVFAIL)
    r.header.id = q.header.id
    r.questions = q.questions
    r.header.rd = q.header.rd
    print("peer-in" if remote else "dns", "source=" + source, flush=True)
    return r


class Peer(socketserver.StreamRequestHandler):
    timeout = 4

    def handle(self):
        try:
            data = receive(self.rfile)
            if not hmac.compare_digest(data[-32:], mac(b"Q" + data[:-32])):
                return
            payload = data[32:-32]
            if payload.startswith(SYNC) and len(payload) == len(SYNC) + 24:
                wire = batch(payload[len(SYNC) :])
            else:
                wire = bytes(resolve(DNSRecord.parse(payload), True).pack())
            self.wfile.write(frame(wire + mac(b"R" + data[:32] + wire)))
        except Exception as exc:
            print("peer error", str(exc), flush=True)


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
SYNC = b"MESH-SYNC-2"
HELLO = b"MESH-HELLO-2"
MAX_FRAME = 262144


def neighbors():
    with peer_lock:
        for host, t in list(discovered.items()):
            if time.monotonic() - t > 35:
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
                s.sendto(body + mac(body), (broadcast, udp_port))
            except OSError as exc:
                log.warning("announce: %s", exc)
            time.sleep(1 if first else 10)
            first = False


def listen(s):
    while True:
        packet, addr = s.recvfrom(1024)
        body = packet[:-32]
        if (
            len(body) != len(HELLO) + 26
            or not body.startswith(HELLO)
            or not hmac.compare_digest(packet[-32:], mac(body))
            or body[len(HELLO) : -10] == epoch
        ):
            continue
        ts, p = struct.unpack("!QH", body[-10:])
        if not p or abs(time.time() - ts) > 30:
            continue
        host = f"{addr[0]}:{p}"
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
            "SELECT seq,expires,wire FROM records WHERE seq>? AND expires>? ORDER BY seq LIMIT 64",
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


def synchronize():
    initialized = set()
    cursors = {}
    while True:
        wake.clear()
        targets = neighbors()
        cursors = {p: c for p, c in cursors.items() if p in targets}
        # Round-robin pages keep a large bootstrap from starving other peers.
        pending = targets
        for _ in range(512):
            again = []
            for host in pending:
                cursor = cursors.get(host, bytes(24))
                try:
                    page = fetch(host, SYNC + cursor)
                    if len(page) < 24:
                        raise ValueError("short page")
                    count = import_page(page[24:])
                    cursors[host] = page[:24]
                    if len(page) > 24:
                        again.append(host)
                    if count or host not in initialized:
                        print("sync", host, "imported", count, flush=True)
                        initialized.add(host)
                except Exception as exc:
                    log.warning("sync %s: %s", host, exc)
            if not again:
                break
            pending = again
        wake.wait(interval)


def start_mesh():
    if broadcast:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", udp_port))
        threading.Thread(target=listen, args=(s,), daemon=True).start()
        threading.Thread(target=announce, daemon=True).start()
    threading.Thread(target=synchronize, daemon=True).start()


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer((bind, peer_port), Peer) as server:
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
