import os, shutil, tempfile, unittest, ssl
from pathlib import Path
from unittest.mock import patch
import identity, limits, meshctl


class PolicyTests(unittest.TestCase):
    def test_persistence_pin_and_revocation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            pins = root / "trust"
            pins.mkdir()
            key, cert = identity.issue(root / "remote")
            self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
            pin = pins / "127.0.0.1_53054.crt"
            shutil.copyfile(cert, pin)
            first = identity.Trust(root / "local", pins)
            self.assertEqual(
                meshctl.fingerprint(cert.read_bytes()), next(iter(first.by_id))
            )

            class Endpoint:
                def getpeercert(self, binary_form):
                    return ssl.PEM_cert_to_DER_cert(cert.read_text())

                def selected_alpn_protocol(self):
                    return identity.ALPN

            first.check(Endpoint(), "127.0.0.1:53054")
            with self.assertRaises(ssl.SSLError):
                first.check(Endpoint(), "127.0.0.2:53054")
            pin.unlink()
            second = identity.Trust(root / "local", pins)
            self.assertEqual(first.id, second.id)
            with self.assertRaises(ssl.SSLError):
                second.check(Endpoint())
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                identity.issue(root / "remote")

    def test_limits(self):
        with patch("limits.time.monotonic", return_value=1) as clock:
            rate = limits.Rate()
            for _ in range(100):
                self.assertTrue(rate.admit("A"))
            self.assertFalse(rate.admit("A"))
            self.assertTrue(rate.admit("B"))
            health = limits.Health()
            for _ in range(4):
                health.report("A", False)
            self.assertFalse(health.ready("A"))
            self.assertTrue(health.ready("B"))
            clock.return_value = 6
            self.assertTrue(health.ready("A"))
            self.assertTrue(rate.admit("A"))
            health.report("A", True)
            self.assertEqual(0, health.status("A")["failures"])


if __name__ == "__main__":
    unittest.main()
