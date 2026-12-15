import unittest
from urllib.parse import parse_qs, urlparse

from totp import generate_secret, provisioning_uri, totp, verify


RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class TotpTests(unittest.TestCase):
    def test_rfc_6238_sha1_vectors(self):
        vectors = {
            59: "287082",
            1111111109: "081804",
            1111111111: "050471",
            1234567890: "005924",
            2000000000: "279037",
            20000000000: "353130",
        }
        for timestamp, expected in vectors.items():
            with self.subTest(timestamp=timestamp):
                self.assertEqual(totp(RFC_SECRET, timestamp=timestamp), expected)

    def test_verification_accepts_nearby_time_window(self):
        code = totp(RFC_SECRET, timestamp=59)
        self.assertTrue(verify(RFC_SECRET, code, timestamp=59, window=0))
        self.assertFalse(verify(RFC_SECRET, "12", timestamp=59))

    def test_new_secret_is_valid_base32_and_sufficiently_long(self):
        secret = generate_secret()
        self.assertGreaterEqual(len(secret), 32)
        self.assertEqual(len(totp(secret, timestamp=0)), 6)

    def test_uri_contains_expected_account_fields(self):
        uri = provisioning_uri(RFC_SECRET, "Example Service", "alex@example.test")
        parsed = urlparse(uri)
        self.assertEqual(parsed.scheme, "otpauth")
        self.assertEqual(parsed.netloc, "totp")
        self.assertEqual(parse_qs(parsed.query)["issuer"], ["Example Service"])
        self.assertIn("Example%20Service%3Aalex%40example.test", parsed.path)

    def test_epoch_verification_skips_negative_time_steps(self):
        code = totp(RFC_SECRET, timestamp=0)
        self.assertTrue(verify(RFC_SECRET, code, timestamp=0, window=1))
        self.assertTrue(verify(RFC_SECRET, code, timestamp=30, window=1))
        self.assertFalse(verify(RFC_SECRET, code, timestamp=60, window=1))

    def test_non_ascii_codes_are_rejected_without_comparison_error(self):
        self.assertFalse(verify(RFC_SECRET, "１２３４５６", timestamp=59))
        self.assertFalse(verify(RFC_SECRET, "١٢٣٤٥٦", timestamp=59))

    def test_bad_timestamps_are_rejected(self):
        for stamp in (-1, -0.5, float("nan"), float("inf"), 2 ** 64 * 30):
            with self.subTest(stamp=stamp):
                with self.assertRaises(ValueError):
                    totp(RFC_SECRET, timestamp=stamp)
                with self.assertRaises(ValueError):
                    verify(RFC_SECRET, "123456", timestamp=stamp)

    def test_invalid_parameters_are_rejected_consistently(self):
        for kwargs in ({"period": 0}, {"period": 2.5}, {"digits": 5},
                       {"digits": 6.0}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    totp(RFC_SECRET, timestamp=59, **kwargs)
                with self.assertRaises(ValueError):
                    verify(RFC_SECRET, "123456", timestamp=59, **kwargs)
                with self.assertRaises(ValueError):
                    provisioning_uri(RFC_SECRET, "Example", "alex", **kwargs)
        with self.assertRaises(ValueError):
            verify(RFC_SECRET, "123456", timestamp=59, window=-1)

    def test_invalid_secret_is_rejected(self):
        with self.assertRaises(ValueError):
            totp("not-valid!")


if __name__ == "__main__":
    unittest.main()
