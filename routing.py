"""Small cache inventory hints. A hint is never proof of a DNS answer."""

import hashlib
import random
import struct

INVENTORY = b"MESH-INVENTORY-4"
MAX_KEYS = 20128
HEADER = struct.Struct("!BI")


def size(count):
    return max(16, (count * 10 + 7) // 8)


def positions(key, n):
    digest = hashlib.blake2b(
        key.encode(), digest_size=28, person=b"meshdns-index-v1"
    ).digest()
    for i in struct.unpack("!7I", digest):
        yield i % (n * 8)


def build(keys, upstream):
    if len(keys) > MAX_KEYS:
        raise ValueError("too many keys")
    bits = bytearray(size(len(keys)))
    for key in keys:
        for i in positions(key, len(bits)):
            bits[i // 8] |= 1 << (i % 8)
    return HEADER.pack(upstream, len(keys)) + bits


def decode(data):
    if len(data) < HEADER.size:
        raise ValueError("short inventory")
    online, count = HEADER.unpack_from(data)
    if online > 1 or count > MAX_KEYS or len(data) != HEADER.size + size(count):
        raise ValueError("invalid inventory")
    return bool(online), count, data[HEADER.size :]


def contains(bits, key):
    return all(bits[i // 8] & (1 << (i % 8)) for i in positions(key, len(bits)))


def plan(key, hosts, summaries, fanout, local):
    # Avoid a fixed first choice when two peers have equivalent hints.
    hosts = list(hosts)
    random.shuffle(hosts)
    matches, gateways, unknown, others = [], [], [], []
    for h in hosts:
        info = summaries.get(h)
        if info is None:
            unknown.append(h)
        elif contains(info[2], key):
            matches.append(h)
        elif info[0]:
            gateways.append(h)
        else:
            others.append(h)
    fallback = gateways + unknown + others
    if matches:
        preferred = matches[:fanout]
        fallback = matches[fanout:] + fallback
    else:
        preferred, fallback = fallback[:fanout], fallback[fanout:]
        if local:
            preferred, fallback = [], preferred + fallback
    # Always include an available upstream in the second wave if no local DoH.
    if matches and not local and gateways:
        fallback.remove(gateways[0])
        fallback.insert(0, gateways[0])
    second = fallback[:fanout] + (["doh"] if local else [])
    if not matches and local:
        return [["doh"], fallback[:fanout]]
    return [preferred, second]
