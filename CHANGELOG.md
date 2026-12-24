# meshDNS 1.0.0

First version of the trusted-group protocol. Linux and Docker Compose. The release image targets linux/amd64.

- Mutual TLS 1.3, pinned Ed25519 certificates, signed LAN announcements and per-peer request limits.
- Selective cache inventories or full replication. Peer health, retry backoff and bounded lookup fanout in selective mode.
- Local read-only web dashboard, REST status, Prometheus and CLI for enrollment.
- DNSSEC via Unbound. Optional local Redis L2 cache via cachedb.
- Offline integration fixtures, partition model and benchmark scripts.

**Breaking change from 0.4.** Upgrade all nodes together. Back up the Compose volume and configuration, remove the old shared key, start with empty PEERS, exchange certificates and verify fingerprints before restoring PEERS. Existing cached responses from 0.x are excluded. There is no automatic trust on first use.

For the offline image, verify SHA256SUMS, then run `docker load -i meshDNS-1.0.0-linux-amd64.tar.gz` followed by `docker compose up -d --no-build --pull never` from the extracted source tree with a trust directory and .env. Optional Redis requires a separate image.

Only join nodes you control or trust. This release does not provide public anonymous membership, independent auditing or consensus for unsigned DNS data.
