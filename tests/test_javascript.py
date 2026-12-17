from __future__ import annotations

import unittest
from unittest import mock

from autorecon.http_util import HttpResult
from autorecon.models import SchemeProbe
from autorecon.scanners.javascript import scan_javascript
from autorecon.target import parse_target


class TestJavascriptScanner(unittest.TestCase):
    def test_extracts_same_origin_routes_and_redacts_indicators(self):
        target = parse_target("https://lab.local")
        probe = SchemeProbe(scheme="https", url="https://lab.local/", reachable=True)

        def fake_request(method, url, **kwargs):
            if url == "https://lab.local/":
                return HttpResult(
                    url=url,
                    final_url=url,
                    status_code=200,
                    body=(
                        '<script src="/static/app.js"></script>'
                        '<script>const next="/api/users?id=7"; '
                        'const api_key="abcdefghijklmnop";</script>'
                    ),
                )
            if url == "https://lab.local/static/app.js":
                return HttpResult(
                    url=url,
                    final_url=url,
                    status_code=200,
                    body='fetch("/auth/login?redirect_uri=/dashboard")',
                )
            raise AssertionError(f"host externo acessado: {url}")

        with mock.patch("autorecon.scanners.javascript.http_request", side_effect=fake_request):
            result = scan_javascript(target, [probe], timeout=1)

        urls = {item.url for item in result.endpoints}
        self.assertIn("https://lab.local/api/users?id=7", urls)
        self.assertIn("https://lab.local/auth/login?redirect_uri=/dashboard", urls)
        self.assertEqual(result.scripts_checked, 1)
        self.assertTrue(result.secret_indicators)
        self.assertNotIn("abcdefghijklmnop", result.secret_indicators[0]["value"])

    def test_external_script_is_not_fetched(self):
        target = parse_target("https://lab.local")
        probe = SchemeProbe(scheme="https", url="https://lab.local/", reachable=True)
        root = HttpResult(
            url="https://lab.local/",
            final_url="https://lab.local/",
            status_code=200,
            body='<script src="https://cdn.example.test/app.js"></script>',
        )
        with mock.patch("autorecon.scanners.javascript.http_request", return_value=root) as request:
            result = scan_javascript(target, [probe], timeout=1)

        request.assert_called_once()
        self.assertEqual(result.scripts_checked, 0)
        self.assertIn("cdn.example.test", result.internal_domains)


if __name__ == "__main__":
    unittest.main()
