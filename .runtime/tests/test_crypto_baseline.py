import importlib.util
from pathlib import Path
import unittest

path=Path(__file__).resolve().parents[1]/'tools/check_crypto_baseline.py'
spec=importlib.util.spec_from_file_location('crypto_baseline',path)
baseline=importlib.util.module_from_spec(spec);spec.loader.exec_module(baseline)

class CryptoBaselineTests(unittest.TestCase):
    def test_patched_lines_pass_and_old_embedded_openssl_is_rejected(self):
        for value in ('OpenSSL 3.5.10 1 Dec 2026','OpenSSL 4.1.1 1 Dec 2026','OpenSSL 4.0.4 1 Dec 2026'):
            self.assertEqual(baseline.require_patched(value),value)
        for value in ('OpenSSL 3.5.9 29 Sep 2026','OpenSSL 4.0.3 29 Sep 2026','OpenSSL 4.2.0',
                      'OpenSSL 4.1.1-dev','LibreSSL 4.1.1','OpenSSL 3.0.23'):
            with self.assertRaises(ValueError):baseline.require_patched(value)
