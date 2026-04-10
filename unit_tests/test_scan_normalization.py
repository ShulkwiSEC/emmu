import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.bugbounty.web.scanner.normalization import (
    extract_parameter_names,
    normalize_endpoint_url,
    unique_preserve_order,
)


class TestScanNormalization(unittest.TestCase):
    def test_extract_parameter_names_from_urls_and_flags(self):
        self.assertEqual(extract_parameter_names("http://example.com/?p=29"), ["p"])
        self.assertEqual(
            extract_parameter_names("http://example.com/index.php/wp-json/oembed/1.0/embed?url=http://example.com/"),
            ["url"],
        )
        self.assertEqual(extract_parameter_names("http://example.com/xmlrpc.php?rsd"), ["rsd"])

    def test_normalize_endpoint_url_collapses_host_fragment_and_default_port(self):
        self.assertEqual(
            normalize_endpoint_url("http://Example.com:80//index.php?a=1#frag"),
            "http://example.com/index.php?a=1",
        )

    def test_unique_preserve_order(self):
        self.assertEqual(unique_preserve_order(["a", "b", "a", "", "b", "c"]), ["a", "b", "c"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
