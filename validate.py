"""Offline DNSSEC integration test using a temporary local trust anchor."""

import statistics
import tempfile, subprocess, sys, os, time, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import dns.message, dns.dnssec, dns.rrset, dns.query, dns.flags
from cryptography.hazmat.primitives.asymmetric import ed25519

private = ed25519.Ed25519PrivateKey.generate()
zone = dns.name.from_text("fixture.org.")
key = dns.dnssec.make_dnskey(private.public_key(), "ED25519", flags=257)
keys = dns.rrset.from_rdata(zone, 300, key)


class Fixture(BaseHTTPRequestHandler):
    def do_POST(self):
        q = dns.message.from_wire(self.rfile.read(int(self.headers["Content-Length"])))
        response = dns.message.make_response(q)
        response.flags |= dns.flags.RA
        question = q.question[0]
        if question.rdtype == 48:
            records = keys
        else:
            records = dns.rrset.from_text(question.name, 300, "IN", "A", "192.0.2.1")
        signature = dns.dnssec.sign(records, private, zone, key, lifetime=3600)
        if str(question.name).startswith("bad."):
            records = dns.rrset.from_text(question.name, 300, "IN", "A", "192.0.2.2")
        response.answer.extend(
            [records, dns.rrset.from_rdata(records.name, 300, signature)]
        )
        self.send_response(200)
        self.end_headers()
        self.wfile.write(response.to_wire())


with tempfile.TemporaryDirectory() as d:
    http = HTTPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    anchor = Path(d) / "key"
    anchor.write_text(keys.to_text() + "\n")
    conf = Path(d) / "test.conf"
    conf.write_text(
        Path("unbound.conf")
        .read_text()
        .replace("/usr/share/dns/root.key", str(anchor))
        .replace("53053", "58053")
        .replace("53056", "58056")
    )
    env = dict(
        os.environ,
        IDENTITY_DIR=d + "/node",
        TRUST_DIR=d + "/trust",
        DOH=f"http://127.0.0.1:{http.server_port}/",
        DB=d + "/db",
        PEERS="",
        DISCOVERY_ADDR="",
        DNS_PORT="58056",
        PEER_PORT="58054",
        API_PORT="58057",
        PEER_BIND="127.0.0.1",
    )
    procs = []
    redis = os.getenv("REDIS_BIN")
    if redis:
        conf.write_text(
            conf.read_text()
            + "\n"
            + Path("cachedb.conf")
            .read_text()
            .split("\n", 1)[1]
            .replace("/data/redis.sock", d + "/redis.sock")
        )
        options = ["--port", "0", "--unixsocket", d + "/redis.sock"]
        if os.getenv("REDIS_TEST_TCP"):
            conf.write_text(
                conf.read_text().replace(
                    'redis-server-path: "' + d + '/redis.sock"',
                    "redis-server-host: 127.0.0.1\n    redis-server-port: 58579",
                )
            )
            options = ["--bind", "127.0.0.1", "--port", "58579"]
        procs.append(
            subprocess.Popen(
                [
                    redis,
                    *options,
                    "--dir",
                    d,
                    "--save",
                    "",
                ]
            )
        )
        time.sleep(0.4)
    backend = len(procs)
    try:
        procs.append(subprocess.Popen([sys.executable, "mesh.py"], env=env))
        procs.append(
            subprocess.Popen(
                [os.getenv("UNBOUND", "/usr/sbin/unbound"), "-d", "-c", str(conf)]
            )
        )
        time.sleep(1)
        for label, code in [("good", 0), ("bad", 2)]:
            q = dns.message.make_query(label + ".fixture.org.", "A", want_dnssec=True)
            r = dns.query.udp(q, "127.0.0.1", port=58053, timeout=6)
            assert r.rcode() == code and (code or r.flags & dns.flags.AD), r
            print(label, r.rcode(), dns.flags.to_text(r.flags))
        timings = []
        for _ in range(100):
            q = dns.message.make_query("good.fixture.org.", "A", want_dnssec=True)
            t = time.perf_counter()
            r = dns.query.udp(q, "127.0.0.1", port=58053, timeout=2)
            timings.append((time.perf_counter() - t) * 1000)
            assert r.flags & dns.flags.AD
        print(
            "warm p50/p95 ms",
            round(statistics.median(timings), 3),
            round(sorted(timings)[94], 3),
        )
        if redis:
            # Drop both in-memory caches and the only upstream.
            for p in procs[backend:]:
                p.terminate()
                p.wait()
            procs.append(subprocess.Popen(procs[-1].args))
            time.sleep(0.6)
            r = dns.query.udp(q, "127.0.0.1", port=58053, timeout=6)
            assert r.flags & dns.flags.AD and r.answer, r
            print("Redis restart offline PASS")
    finally:
        for p in procs:
            p.terminate()
            p.wait()
