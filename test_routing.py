import unittest
import routing


class Routing(unittest.TestCase):
    def test_inventory(self):
        keys = [f"v3:n{i}.example./1" for i in range(20000)]
        packet = routing.build(keys, True)
        online, count, bits = routing.decode(packet)
        self.assertTrue(online)
        self.assertEqual(count, len(keys))
        self.assertTrue(all(routing.contains(bits, k) for k in keys))
        fp = sum(routing.contains(bits, f"v3:m{i}.example./1") for i in range(20000))
        print(f"{len(packet)} bytes; false positives {fp}/20000")
        self.assertLess(fp, 300)
        for data in (b"", packet[:-1], packet + b"x"):
            with self.assertRaises(ValueError):
                routing.decode(data)

    def test_routes(self):
        def hint(keys, up=False):
            return routing.decode(routing.build(keys, up))

        nodes = {"hit": hint(["q"]), "gateway": hint([], True)}
        hosts = list(nodes) + list(map(str, range(1000)))
        self.assertEqual(
            routing.plan("q", hosts, nodes, 1, False), [["hit"], ["gateway"]]
        )
        for local in (True, False):
            for key in ("q", "cold"):
                waves = routing.plan(key, hosts, nodes, 2, local)
                seen = sum(waves, [])
                self.assertEqual(len(seen), len(set(seen)))
                self.assertEqual("doh" in seen, local)
                self.assertLessEqual(len(set(seen) - {"doh"}), 4)
        self.assertEqual(routing.plan("cold", hosts, nodes, 1, False)[0], ["gateway"])
        self.assertEqual(routing.plan("cold", hosts, nodes, 1, True)[0], ["doh"])


if __name__ == "__main__":
    unittest.main()
