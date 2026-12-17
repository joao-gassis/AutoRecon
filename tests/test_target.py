"""Testes de validação/normalização de alvo."""

import unittest

from autorecon.exceptions import ValidationError
from autorecon.target import parse_target, split_lines


class TestParseTarget(unittest.TestCase):
    def test_domain(self):
        t = parse_target("example.com")
        self.assertEqual(t.host, "example.com")
        self.assertFalse(t.is_ip)
        self.assertIsNone(t.port_hint)

    def test_domain_normalizes_case_and_trailing_dot(self):
        t = parse_target("  Example.COM. ")
        self.assertEqual(t.host, "example.com")

    def test_ipv4(self):
        t = parse_target("192.0.2.10")
        self.assertEqual(t.host, "192.0.2.10")
        self.assertTrue(t.is_ip)

    def test_ipv6_bare(self):
        t = parse_target("::1")
        self.assertEqual(t.host, "::1")
        self.assertTrue(t.is_ip)

    def test_ipv6_bracketed(self):
        t = parse_target("[::1]")
        self.assertEqual(t.host, "::1")

    def test_url(self):
        t = parse_target("https://Example.com:8443/admin?x=1")
        self.assertEqual(t.host, "example.com")
        self.assertEqual(t.scheme_hint, "https")
        self.assertEqual(t.port_hint, 8443)
        self.assertEqual(t.path_hint, "/admin")

    def test_host_with_port(self):
        t = parse_target("lab.local:8080")
        self.assertEqual(t.host, "lab.local")
        self.assertEqual(t.port_hint, 8080)

    def test_idn_domain(self):
        t = parse_target("exemplo.com.br")
        self.assertEqual(t.host, "exemplo.com.br")

    def test_subdomain(self):
        t = parse_target("a-b.c-d.example.org")
        self.assertEqual(t.host, "a-b.c-d.example.org")

    def test_invalid_empty(self):
        with self.assertRaises(ValidationError):
            parse_target("")

    def test_invalid_spaces(self):
        with self.assertRaises(ValidationError):
            parse_target("not a host")

    def test_invalid_chars(self):
        with self.assertRaises(ValidationError):
            parse_target("bad_host!!")

    def test_invalid_scheme(self):
        with self.assertRaises(ValidationError):
            parse_target("ftp://example.com")

    def test_invalid_port(self):
        with self.assertRaises(ValidationError):
            parse_target("https://example.com:99999/")

    def test_numeric_tld_rejected(self):
        with self.assertRaises(ValidationError):
            parse_target("1.2.3")

    def test_label_too_long(self):
        with self.assertRaises(ValidationError):
            parse_target("a" * 64 + ".com")

    def test_split_lines(self):
        self.assertEqual(split_lines("80,443 8080\n9000"), ["80", "443", "8080", "9000"])
        self.assertEqual(split_lines(None), [])


if __name__ == "__main__":
    unittest.main()
