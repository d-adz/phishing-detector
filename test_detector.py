import unittest
from pathlib import Path

from detector import analyse


class DetectorTests(unittest.TestCase):
    def test_phishing_sample_is_flagged(self):
        score, verdict, _ = analyse(Path("sample_phish.eml").read_bytes())
        self.assertEqual(verdict, "LIKELY PHISHING")

    def test_safe_sample_is_clean(self):
        score, _, findings = analyse(Path("sample_safe.eml").read_bytes())
        self.assertEqual((score, findings), (0, []))


if __name__ == "__main__":
    unittest.main()
