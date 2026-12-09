import unittest
from detector import detect


def event(minute, second=0, source="192.0.2.10", host="gateway"):
    return (f"2026-01-01T00:{minute:02}:{second:02}Z {host} sshd[10]: "
            f"Failed password for invalid user demo from {source} port 50000 ssh2")


class DetectorTests(unittest.TestCase):
    def test_below_threshold(self):
        self.assertEqual(list(detect([event(0)] * 4)), [])

    def test_inclusive_boundary_and_evidence(self):
        rows = [event(0)] * 4 + [event(2)]
        self.assertEqual(list(detect(rows))[0]["evidence_lines"], [1, 2, 3, 4, 5])

    def test_expiry(self):
        self.assertEqual(list(detect([event(0)] * 4 + [event(2, 1)])), [])

    def test_group_isolation(self):
        rows = [event(0)] * 4 + [event(0, host="other"), event(0, source="2001:db8::1")]
        self.assertEqual(list(detect(rows)), [])

    def test_rearm_and_suppression(self):
        rows = [event(0)] * 8 + [event(3)] * 5
        self.assertEqual(len(list(detect(rows))), 2)

    def test_reordered_and_success(self):
        rows = [event(1), event(0).replace("Failed", "Accepted"), event(0)]
        self.assertEqual(list(detect(rows, 2))[0]["evidence_lines"], [3, 1])

    def test_invalid_source(self):
        with self.assertRaisesRegex(ValueError, "line 1"):
            list(detect([event(0, source="invalid")]))


if __name__ == "__main__":
    unittest.main()

