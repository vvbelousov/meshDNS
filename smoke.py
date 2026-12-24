import sqlite3, os, subprocess, sys, tempfile, time, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from dnslib import DNSRecord, RR, A


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        q = DNSRecord.parse(self.rfile.read(int(self.headers["Content-Length"])))
        r = q.reply()
        r.add_answer(RR(q.q.qname, rdata=A("192.0.2.7"), ttl=60))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(r.pack())


def start(n, peers="", key="a" * 32, lan=False):
    p = subprocess.Popen(
        [sys.executable, "mesh.py"],
        env=dict(
            os.environ,
            MESH_KEY=key,
            PEER_BIND="127.0.0.1",
            SYNC_SECONDS="1",
            DISCOVERY_PORT="55080",
            DISCOVERY_ADDR="127.255.255.255" if lan else "",
            PEERS=peers,
            DNS_PORT=str(54000 + n),
            PEER_PORT=str(55000 + n),
            DB=tmp + "/" + str(n),
            DOH="http://127.0.0.1:56000/" if n == 1 else "off",
        ),
    )
    procs.append(p)
    time.sleep(0.35)
    assert p.poll() is None
    return p


def query(n, tcp=False, ok=True, name="mesh.test"):
    q = DNSRecord.question(name)
    r = DNSRecord.parse(q.send("127.0.0.1", 54000 + n, tcp=tcp, timeout=4))
    assert q.header.id == r.header.id
    if ok:
        assert str(r.rr[0].rdata) == "192.0.2.7" and 0 < r.rr[0].ttl <= 60
    else:
        assert r.header.rcode == 2


def snapshot(n):
    with sqlite3.connect(tmp + "/" + str(n)) as db:
        return dict(db.execute("SELECT k,expires FROM records"))


def wait_for(n, expected):
    for _ in range(100):
        if snapshot(n) == expected:
            return
        time.sleep(0.05)
    raise AssertionError((n, len(snapshot(n)), len(expected)))


with tempfile.TemporaryDirectory() as tmp:
    procs = []
    http = HTTPServer(("127.0.0.1", 56000), Mock)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        a = start(1)
        b = start(2, "127.0.0.1:55001")
        query(2)
        start(3, "127.0.0.1:55002", "b" * 32)
        query(3, ok=False)
        a.terminate()
        a.wait()
        b.terminate()
        b.wait()
        start(2)
        query(2, True)
        start(4, "127.0.0.1:55002")
        query(4)
        for p in procs:
            p.terminate()
            p.wait()
        a = start(1, lan=True)
        for i in range(70):
            query(1, name=f"x{i}.test")
        b = start(5, lan=True)
        wait_for(5, snapshot(1))
        query(1, name="delta.test")
        wait_for(5, snapshot(1))
        a.terminate()
        a.wait()
        query(5, name="delta.test")
        print("PASS")
    finally:
        for p in procs:
            p.terminate()
            p.wait()
