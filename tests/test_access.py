import os
import stat
import tempfile
import unittest

from server.access import Access, load_pin


class AccessTest(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.a = Access("12345678", lambda: self.now)

    def test_pin(self):
        self.assertEqual(self.a.check("192.168.1.5", "12345678"), 0)
        self.assertEqual(self.a.check("100.100.1.1", "12345678"), 0)
        self.assertEqual(self.a.check("192.168.1.5", "é"), 401)

    def test_strangers(self):
        self.assertEqual(self.a.check("8.8.8.8", "12345678"), 403)
        self.assertEqual(self.a.check("nonsense", "12345678"), 403)

    def test_lockout_is_per_address_and_ends(self):
        for _ in range(5):
            self.assertEqual(self.a.check("192.168.1.5", "0"), 401)
        self.assertEqual(self.a.check("192.168.1.5", "12345678"), 429)
        self.assertEqual(self.a.check("192.168.1.6", "12345678"), 0)
        self.now = 301
        self.assertEqual(self.a.check("192.168.1.5", "12345678"), 0)

    def test_empty_is_not_a_guess(self):
        for _ in range(20):
            self.assertEqual(self.a.check("192.168.1.5", ""), 401)
        self.assertEqual(self.a.check("192.168.1.5", "12345678"), 0)

    def test_pin_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "pin")
            pin = load_pin(path)
            self.assertRegex(pin, r"^\d{8}$")
            self.assertEqual(load_pin(path), pin)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
