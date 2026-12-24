"""Deterministic routing model, not a network throughput benchmark."""

import random
import routing


def main():
    random.seed(41)
    names = [f"v1tls:site{i}.example./1" for i in range(500)]
    nodes = {str(i): set(random.sample(names, 50)) for i in range(1000)}
    summaries = {
        h: routing.decode(routing.build(list(keys), False)) for h, keys in nodes.items()
    }
    for offline in [0, 500, 900, 1000]:
        live = set(list(nodes)[offline:])
        hits = contacts = 0
        for key in names:
            for wave in routing.plan(key, nodes, summaries, 2, False):
                contacts += len(wave)
                if any(h in live and key in nodes[h] for h in wave):
                    hits += 1
                    break
        assert contacts <= 4 * len(names)
        if offline == 0:
            assert hits == len(names)
        if offline == 1000:
            assert hits == 0
        print(
            f"offline={offline} hits={hits}/{len(names)} mean_contacts={contacts/len(names):.2f}"
        )


if __name__ == "__main__":
    main()
