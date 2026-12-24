"""Offline DNSSEC integration test using a temporary local trust anchor."""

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
        MESH_KEY="a" * 64,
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
    finally:
        for p in procs:
            p.terminate()
            p.wait()
