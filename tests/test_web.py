"""The live demo's server: input limits, error messages and the per-check deadline.

These run the real http.server on a free local port; the deadline test swaps in
a tiny deadline instead of waiting 45 seconds.
"""
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from web import server


class DemoServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.quiet = mock.patch.object(server.Handler, "log_message", lambda *args: None)
        cls.quiet.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.quiet.stop()

    def setUp(self):
        server._recent_requests.clear()

    def post(self, payload, raw=None):
        data = raw if raw is not None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(self.base + "/api/check", data=data,
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_page_health_and_examples_are_served(self):
        for path, kind in (("/", "text/html"), ("/healthz", "text/plain"), ("/api/examples", "application/json")):
            with urllib.request.urlopen(self.base + path, timeout=10) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(kind, response.headers["Content-Type"])

    def test_unknown_paths_are_404_json(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.base + "/nope", timeout=10)
        self.assertEqual(caught.exception.code, 404)

    def test_bad_requests_get_one_plain_sentence(self):
        cases = [
            (None, b"not json"),
            ({"mode": "search"}, None),
            ({"pattern": 5}, None),
            ({"pattern": "a", "mode": "scan"}, None),
            ({"pattern": "a" * (server.MAX_PATTERN_CHARS + 1)}, None),
        ]
        for payload, raw in cases:
            status, body = self.post(payload, raw)
            self.assertEqual(status, 400, (payload, raw))
            self.assertIsInstance(body["error"], str)

    def test_a_safe_pattern_is_answered_with_a_full_result(self):
        status, body = self.post({"pattern": "^[a-z]+$", "mode": "fullmatch"})
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "safe")
        self.assertIn("elapsed_s", body)

    def test_a_check_past_the_deadline_is_stopped_and_explained(self):
        with mock.patch.object(server, "CHECK_DEADLINE_S", 0.01):
            status, body = self.post({"pattern": "^(a+)+$", "mode": "fullmatch"})
        self.assertEqual(status, 504)
        self.assertIn("command-line tool", body["error"])

    def test_one_client_is_rate_limited(self):
        with mock.patch.object(server, "REQUESTS_PER_MINUTE", 1):
            self.post({"pattern": "a"})
            status, body = self.post({"pattern": "a"})
        self.assertEqual(status, 429)
        self.assertIn("minute", body["error"])


if __name__ == "__main__":
    unittest.main()
