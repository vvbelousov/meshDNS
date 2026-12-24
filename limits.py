"""Bound concurrent work and temporarily avoid unavailable destinations."""

import threading, time, socketserver


class Health:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}

    def report(self, host, success):
        with self.lock:
            failures = self.entries.get(host, (0, 0))[0]
            failures = 0 if success else min(8, failures + 1)
            delay = 0 if failures < 2 else min(60, 2 ** (failures - 2))
            self.entries[host] = (failures, time.monotonic() + delay)

    def status(self, host):
        with self.lock:
            f, t = self.entries.get(host, (0, 0))
            return dict(
                failures=f, retry_seconds=round(max(0, t - time.monotonic()), 2)
            )

    def ready(self, host):
        return not self.status(host)["retry_seconds"]


class PeerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64
    slots = threading.BoundedSemaphore(32)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self.slots.release()


class Rate:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {}

    def admit(self, host):
        with self.lock:
            now = time.monotonic()
            tokens, last = self.data.get(host, (100, now))
            tokens = min(100, tokens + (now - last) * 50)
            self.data[host] = (tokens - 1 if tokens >= 1 else tokens, now)
            return tokens >= 1
