# Verification notes

Reproduce the commands in README.md on a disposable Linux host with Docker. The test scripts use local synthetic names, temporary identities and HTTP fixtures. The simulator does not create sockets. No public DNS, time-sensitive third-party test domains or traffic generators against external systems are required.

| Check | Local result |
|---|---|
| test_identity.py | Pin mismatch, persistence, revocation after reload, private file mode, rate and cooldown checks passed |
| test_routing.py | 20,000 keys, 25,005 bytes including header, zero false negatives, 175 false positives in 20,000 negatives |
| smoke.py | Mutual TLS rejection, DNS UDP/TCP, persisted cache, signed discovery, PEX, 64+7 bootstrap, delta, prefetch, selective lookup and fallback passed |
| validate.py | Signed local zone returned AD. Changed address returned SERVFAIL. With Redis, a signed response survived validator restart without the backend. |
| Dashboard | Chromium loaded live status at viewport widths 390 and 1280 without horizontal page overflow |
| Compose | Both configurations passed docker compose config --quiet with CLI 2.26.1 |

The local environment lacked a Docker daemon. Python dependencies were installed into a clean Python 3.12 environment. The local Unbound 1.26.3 test substituted an empty interface list because the host disallowed interface enumeration. The test Redis 8.0.2 instance used loopback TCP because Unix socket connections were restricted. These test substitutions are not part of the production image. GitHub Actions is configured to exercise normal container networking and the Unix socket. Check Actions for actual build and publication status.

## Measurements

benchmark.py sends four concurrent streams to the backend over UDP loopback. A sample with 100 distinct names and 1,000 repeated lookups completed at 173 and 661 queries/s respectively. Warm median 3.83 ms, p95 16.42 ms. This includes client overhead. It does not measure WAN speed, TLS throughput or Unbound client performance.

validate.py separately measures 100 sequential signed warm queries through Unbound. Across two runs p50 was 0.33–0.59 ms without Redis and 0.36–1.00 ms with Redis. Noise exceeds any useful speed comparison. Redis is optional for retaining a second cache across validator restarts.

simulate.py uses a fixed random seed, 1,000 candidate peers and 500 names. Each peer starts with 50 names. The model keeps stale inventories after a partition, uses fanout two over two waves, no upstream and no previous local hits. Sample successful lookups out of 500 were 500 with all peers up, 473 with half offline, 176 with 90% offline and zero with all offline. This is a stress model for route selection beyond the live neighbor cap, not evidence of a 1,000-host deployment.

## Before broad deployment

Test a real partition and recovery on the intended LAN/VPN. Compare answers by region, record omitted names, verify DNSSEC after TTL expiry and exercise certificate rotation. No public-network security claims or externally audited performance guarantees are made.

The initial [1.0 CI test job](https://github.com/vvbelousov/meshDNS/actions/runs/51688634761/job/159781327175) passed on an Ubuntu runner with Docker, including Redis over a Unix socket and unmodified interface enumeration. The warm local backend sample there measured 2,343 queries/s, p95 1.99 ms. Registry publication is a separate operation.
