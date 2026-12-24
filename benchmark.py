"""Loopback-only DNS backend benchmark with fixtures, no public DNS traffic."""

import subprocess, tempfile, os, time, sys, threading, statistics
from concurrent.futures import ThreadPoolExecutor
from urllib.request import urlopen
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dnslib import DNSRecord, RR, A


class Source(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        q = DNSRecord.parse(self.rfile.read(int(self.headers["Content-Length"])))
        r = q.reply()
        r.add_answer(RR(q.q.qname, rdata=A("192.0.2.1"), ttl=600))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(r.pack())


def query(i):
    q = DNSRecord.question(f"x{i%100}.example")
    t = time.perf_counter()
    r = DNSRecord.parse(q.send("127.0.0.1", 59056, timeout=4))
    assert q.header.id == r.header.id and str(r.rr[0].rdata) == "192.0.2.1"
    return 1000 * (time.perf_counter() - t)


with tempfile.TemporaryDirectory() as d:
    src = ThreadingHTTPServer(("127.0.0.1", 0), Source)
    threading.Thread(target=src.serve_forever, daemon=True).start()
    p = subprocess.Popen(
        [sys.executable, "mesh.py"],
        stdout=subprocess.DEVNULL,
        env=dict(
            os.environ,
            DNS_PORT="59056",
            API_PORT="59057",
            PEER_PORT="59054",
            PEER_BIND="127.0.0.1",
            PEERS="",
            DISCOVERY_ADDR="",
            TRUST_DIR=d + "/trust",
            IDENTITY_DIR=d + "/node",
            DB=d + "/db",
            DOH=f"http://127.0.0.1:{src.server_port}/",
        ),
    )
    try:
        for _ in range(50):
            try:
                with urlopen("http://127.0.0.1:59057/healthz", timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        assert p.poll() is None
        with ThreadPoolExecutor(4) as pool:
            for n in (100, 1000):
                t = time.perf_counter()
                values = sorted(pool.map(query, range(n)))
                print(
                    f"n={n} qps={n/(time.perf_counter()-t):.0f} median={statistics.median(values):.2f}ms p95={values[int(.95*n)-1]:.2f}ms"
                )
    finally:
        p.terminate()
        p.wait()
