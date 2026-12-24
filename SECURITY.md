# Security policy

The 1.0 protocol is intended for mutually trusted hosts on a private IPv4 LAN or VPN. Keep TCP 53054 restricted to participants. UDP 53055 is optional and carries signed, unencrypted presence announcements. The web console and raw backend are loopback-only. Do not proxy them publicly. All local processes can read status and call the backend.

Each host has a two-year Ed25519 self-signed leaf. Outbound connections check the exact certificate for the destination. Inbound membership is by certificate, independent of source IP. Adding a pin authorizes both sending queries and reading the complete positive cache. An inventory permits name guessing. Never forward private zones or sensitive query data to an untrusted group. Peers and the configured DoH provider can observe queries. No network anonymity is provided.

Unbound validates signed data on the client port, not during import. A trusted participant can still supply incorrect unsigned replies, withhold records, influence routing, or cause denial of service. Backoff measures availability, not correctness. A compromised key requires revocation on every host and an investigation of previously imported data. Recreate affected caches from clean backups if necessary. Revocation does not erase historical data or revoke other nodes transitively. Protect volume backups like private keys.

Report suspected vulnerabilities privately through GitHub private vulnerability reporting if enabled or contact the maintainer through their published GitHub profile. Do not post keys, private query names or actionable vulnerability details in public issues. No independent audit has been performed.
