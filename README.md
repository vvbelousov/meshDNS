# meshDNS 1.0.0

[Русский](README.ru.md) · [Protocol](PROTOCOL.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Apache 2.0](LICENSE)

meshDNS is a cooperative cache for ordinary Internet DNS. Run it on two or more trusted Linux hosts, including machines with no upstream DNS. Each node stores answers in SQLite and can ask its neighbors over mutual TLS. A local Unbound resolver validates DNSSEC before answering clients. No coordinator is required.

**Scope:** trusted private networks. Peers can read the entire shared cache and influence unsigned responses. DNS cannot restore network routes. Disconnected nodes need cached answers and any required DNSSEC proofs. No new names or alternative DNS roots are introduced.

## Start a single node

Requires Linux, Docker Engine with Compose v2 and Python 3.10+ on the host. The default installation builds the image. Keep the system clock synchronized and leave host ports 53053–53057 free. A node with DoH needs an independent system resolver for the upstream hostname.

```sh
git clone https://github.com/vvbelousov/meshDNS.git
cd meshDNS
python3 meshctl.py up
dig @127.0.0.1 -p 53053 cloudflare.com A +dnssec
curl -fsS http://127.0.0.1:53057/v1/status
```

Open [the dashboard](http://127.0.0.1:53057/) locally or use `ssh -L 53057:127.0.0.1:53057 user@host`. Start with empty PEERS on every machine. The CLI creates .env only if absent. Do not copy a node's data volume to another machine.

## Pair nodes A and B

Example addresses are 10.77.0.1 and 10.77.0.2. Replace them with actual interface addresses. Run the initial setup on both hosts first. In the corresponding checkout on A run `python3 meshctl.py export A.crt`. On B run `python3 meshctl.py export B.crt`. Transfer only the public .crt files. Compare each printed SHA-256 digest via an independent trusted channel. Export and trust refuse to overwrite files.

On A, after copying B.crt into the checkout, run

```sh
python3 meshctl.py trust 10.77.0.2 B.crt SHA256_B
```

On B run

```sh
python3 meshctl.py trust 10.77.0.1 A.crt SHA256_A
```

Replace each SHA256 placeholder with the hex digest. Edit .env on each host.

| Setting | A | B |
|---|---|---|
| PEER_BIND | 10.77.0.1 | 10.77.0.2 |
| PEERS | 10.77.0.2:53054 | 10.77.0.1:53054 |
| DOH | https://cloudflare-dns.com/dns-query | off |
| CACHE_MODE | full | full |

On both hosts run `docker compose up -d --force-recreate --pull never`. Allow TCP 53054 only between these machines. Check /v1/peers. For a replication test, warm an A record through A, then check fresh_records on B before querying B. A positive entry alone does not guarantee offline validation. For an isolated test use the fixtures below.

To revoke B, remove it from PEERS on A, run `python3 meshctl.py revoke 10.77.0.2`, then recreate services. Repeat on all participants. Pins are loaded at process startup. For rotation provision a new identity on a separate volume and exchange new public certificates before switching over. Never use `docker compose down -v` unless losing private keys and data is intended.

## Configuration and operations

| .env setting | Meaning |
|---|---|
| PEERS | Static IPv4:port list, comma separated, up to 32. Every endpoint must have a matching trust/IP_PORT.crt. |
| PEER_BIND | Local IPv4 address. Defaults to loopback. |
| PEER_CIDRS | Comma-separated IPv4 ranges allowed in peer lists. Empty disables list retrieval. Only pinned addresses are accepted. |
| DISCOVERY_ADDR | Optional interface broadcast address from ip -4 addr. Allow UDP 53055 on this LAN only. Signed discovery still requires a pin. |
| CACHE_MODE | selective downloads summaries, full copies positive records including unrequested names. The choice controls imports only. |
| FANOUT | 1–8 peers per wave in selective mode, default 2. |
| SYNC_SECONDS | Delay between inventory or replication passes, default 30. |
| PREFETCH_HITS | Backend request threshold for refreshing hot names, default 3. Late hits can trigger refresh earlier. Set 0 to disable backend prefetch. |
| DOH | HTTPS DNS endpoint or off. Plain HTTP is only for local fixtures. |
| STALE_SECONDS | Grace period for local fallback after lookup failures. Default 0. Old addresses may change ownership. Expired signatures still fail validation. |

| Endpoint | Function |
|---|---|
| 127.0.0.1:53053 UDP/TCP | Validating DNS for applications |
| 127.0.0.1:53056 UDP/TCP | Raw backend, no DNSSEC validation |
| 127.0.0.1:53057 | Read-only dashboard, /healthz, /v1/status, /v1/peers, /metrics |

/healthz checks the backend process and SQLite, not external connectivity. Prometheus counters measure backend traffic including peer queries. Unbound can answer from memory without touching the backend. A high retry count indicates transport or protocol problems. Check the clock, pins, interface and firewall. Certificates expire after two years. Back up the Compose volume and trust directory separately. Rebuild images for root key and package updates.

### Optional Redis

```sh
docker compose -f compose.yaml -f compose.cachedb.yaml up -d
```

Unbound uses a local Redis cachedb over a shared Unix socket. Redis has no network interface exposed and persistence is disabled. It can survive a validator restart while Redis remains up. It is not the replication transport. Use both -f arguments for subsequent operations in this mode. Return to the basic stack with `docker compose up -d --remove-orphans` in a dedicated project.

### Migration and tests

Read [breaking changes](CHANGELOG.md) before upgrading 0.x. Tests use synthetic data. Run after building the image.

```sh
docker run --rm mesh-dns:local python -m unittest test_identity test_routing
for test in smoke validate simulate benchmark; do
  docker run --rm mesh-dns:local python "$test.py" || exit 1
done
```

[Testing notes](TESTING.md) cover reproducibility, results and limits. Contributions are welcome via pull requests with tests. Report security issues privately per SECURITY.md.

The design draws on [MeshDNS-Artifact](https://github.com/mahbubasif/MeshDNS-Artifact), [CoDoNS](https://www.cs.cornell.edu/people/egs/beehive/codons-sigcomm04/) and [CoDNS](https://codeen.cs.princeton.edu/codns/). This is an independent implementation.
