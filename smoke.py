import json, identity, shutil
from pathlib import Path
from urllib.request import urlopen
import sqlite3, os, subprocess, sys, tempfile, time, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from dnslib import DNSRecord, RR, A


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        q = DNSRecord.parse(self.rfile.read(int(self.headers["Content-Length"])))
        r = q.reply()
        r.add_answer(
            RR(
                q.q.qname,
                rdata=A("192.0.2.7"),
                ttl=7 if str(q.q.qname) == "hot.test." else 60,
            )
        )
        self.send_response(200)
        self.end_headers()
        self.wfile.write(r.pack())


def start(n, peers="", lan=False, mode="full"):
    p = subprocess.Popen(
        [sys.executable, "mesh.py"],
        env=dict(
            os.environ,
            CACHE_MODE=mode,
            FANOUT="1",
            API_PORT=str(57000 + n),
            PEER_CIDRS="127.0.0.0/8",
            PEX_PORTS="55001,55002,55005",
            PREFETCH_HITS="3",
            IDENTITY_DIR=f"{tmp}/node{n}",
            TRUST_DIR=f"{tmp}/trust{n}",
            PEER_BIND="127.0.0.1",
            SYNC_SECONDS="60" if n == 7 else "1",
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
    for _ in range(60):
        assert p.poll() is None
        try:
            with urlopen(f"http://127.0.0.1:{57000+n}/healthz", timeout=1):
                break
        except OSError:
            time.sleep(0.05)
    else:
        raise AssertionError("node startup timed out")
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
    for i in range(1, 8):
        directory = Path(tmp) / f"trust{i}"
        directory.mkdir()
        identity.issue(f"{tmp}/node{i}")
    for i in range(1, 8):
        for j in range(1, 8):
            if j != i and j != 3:
                shutil.copyfile(
                    f"{tmp}/node{j}/node.crt", f"{tmp}/trust{i}/127.0.0.1_{55000+j}.crt"
                )
    procs = []
    http = HTTPServer(("127.0.0.1", 56000), Mock)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        a = start(1)
        b = start(2, "127.0.0.1:55001")
        query(2)
        time.sleep(0.2)
        start(3, "127.0.0.1:55002")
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
        a = start(1, "127.0.0.1:55005")
        c = start(6, "127.0.0.1:55001")
        for _ in range(30):
            details = json.load(urlopen("http://127.0.0.1:57006/v1/peers"))
            if any(d["address"] == "127.0.0.1:55005" and d.get("ok") for d in details):
                break
            time.sleep(0.2)
        else:
            raise AssertionError(details)
        for _ in range(3):
            query(1, name="hot.test")
        old = snapshot(1)["v1tls:hot.test./1"]
        for _ in range(40):
            if snapshot(1)["v1tls:hot.test./1"] > old:
                break
            time.sleep(0.2)
        else:
            raise AssertionError("no prefetch")
        assert (
            b"meshdns_prefetch_total 1"
            in urlopen("http://127.0.0.1:57001/metrics").read()
        )
        # A fresh selective node learns only the inventory, then fetches
        # one key, then falls back to the gateway after the cache peer dies.
        for p in procs:
            p.terminate()
            p.wait()
        os.unlink(tmp + "/1")  # Only node 5 should advertise delta.test.
        a = start(1, mode="selective")
        b = start(5, mode="selective")
        query(1, name="only-a.test")
        c = start(7, "127.0.0.1:55005,127.0.0.1:55001", mode="selective")

        def status():
            return json.load(urlopen("http://127.0.0.1:57007/v1/status"))

        for _ in range(30):
            info = status()
            if len(info["peers"]) == 2 and all(h.get("ok") for h in info["peers"]):
                break
            time.sleep(0.1)
        else:
            raise AssertionError(info)
        assert not snapshot(7)
        query(7, name="only-a.test")
        assert len(snapshot(7)) == 1 and status()["metrics"]["peer_requests_total"] == 1
        b.terminate()
        b.wait()
        query(7, name="delta.test")
        assert status()["metrics"]["fallback_total"] == 1
        a.terminate()
        a.wait()
        query(7, name="only-a.test")
        print("PASS")
    finally:
        for p in procs:
            p.terminate()
            p.wait()
