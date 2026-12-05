"""Tests for the local web page and its JSON endpoints."""

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from esp32crash.web import Handler, list_samples


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def url(self, path):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def get(self, path):
        with urllib.request.urlopen(self.url(path), timeout=5) as response:
            return response.status, response.read().decode("utf-8")

    def post(self, path, payload, raw=False):
        body = payload if raw else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.url(path), data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode("utf-8")

    def test_index_page(self):
        status, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("ESP32 Crash Decoder", body)
        self.assertIn("Diagnose", body)

    def test_samples_endpoint(self):
        status, body = self.get("/api/samples")
        self.assertEqual(status, 200)
        names = json.loads(body)["samples"]
        self.assertEqual(len(names), 10)
        self.assertIn("01_loadprohibited_null_pointer.log", names)

    def test_load_one_sample(self):
        status, body = self.get("/api/samples/01_loadprohibited_null_pointer.log")
        self.assertEqual(status, 200)
        self.assertIn("Guru Meditation Error", json.loads(body)["text"])

    def test_unknown_sample(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.get("/api/samples/../../etc/passwd")
        self.assertEqual(caught.exception.code, 404)

    def test_diagnose(self):
        status, body = self.post(
            "/api/diagnose",
            {"log": "Guru Meditation Error: Core  0 panic'ed (LoadProhibited). Exception was unhandled.\n"},
        )
        self.assertEqual(status, 200)
        report = json.loads(body)
        self.assertEqual(report["findings"][0]["rule_id"], "panic.load_prohibited")
        self.assertEqual(report["findings"][0]["severity"], "critical")

    def test_bad_json_is_rejected(self):
        status, body = self.post("/api/diagnose", b"not json", raw=True)
        self.assertEqual(status, 400)
        self.assertIn("JSON", json.loads(body)["error"])

    def test_missing_log_field_is_rejected(self):
        status, body = self.post("/api/diagnose", {"nope": "x"})
        self.assertEqual(status, 400)

    def test_empty_log_is_handled(self):
        status, body = self.post("/api/diagnose", {"log": ""})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["findings"], [])

    def test_unknown_route(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.get("/api/nope")
        self.assertEqual(caught.exception.code, 404)

    def test_samples_exist(self):
        self.assertEqual(len(list_samples()), 10)


if __name__ == "__main__":
    unittest.main()
