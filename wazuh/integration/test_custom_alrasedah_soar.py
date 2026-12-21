"""Tests of the Wazuh integration script (TH4-016: API key out of the command line).

Run: python3 -m unittest discover -s wazuh/integration -p 'test_*.py'
"""
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("soar_integration", os.path.join(HERE, "custom-alrasedah-soar.py"))
integration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integration)

RECEIVED = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        RECEIVED.append((self.path, self.headers.get("Authorization"), json.loads(body)))
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "Created", "alertId": "~1"}')

    def log_message(self, *args):
        pass


class IntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:{}".format(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        RECEIVED.clear()
        self.dir = tempfile.mkdtemp()
        integration.CONFIG_FILE = os.path.join(self.dir, "alrasedah-soar.json")
        integration.LOG_FILE = os.path.join(self.dir, "integrations.log")
        self.alert = os.path.join(self.dir, "alert.json")
        with open(self.alert, "w") as f:
            json.dump({"id": "1700000000.1", "rule": {"level": 10}}, f)

    def config(self, **settings):
        with open(integration.CONFIG_FILE, "w") as f:
            json.dump(settings, f)

    def log(self):
        with open(integration.LOG_FILE) as f:
            return f.read()

    def test_key_from_settings_file_with_empty_key_argument(self):
        self.config(api_key="file-key")
        self.assertEqual(integration.main(["script", self.alert, "", self.url]), 0)
        self.assertEqual(RECEIVED[0][1], "Bearer file-key")
        self.assertEqual(RECEIVED[0][0], "/api/connector/wazuh/alert")
        self.assertNotIn("warning", self.log())

    def test_key_from_settings_file_without_key_argument(self):
        self.config(api_key="file-key", server="wazuh-prod")
        self.assertEqual(integration.main(["script", self.alert, self.url]), 0)
        self.assertEqual(RECEIVED[0][1], "Bearer file-key")
        self.assertEqual(RECEIVED[0][0], "/api/connector/wazuh/alert?server=wazuh-prod")

    def test_settings_file_wins_over_command_line(self):
        self.config(api_key="file-key")
        self.assertEqual(integration.main(["script", self.alert, "cli-key", self.url]), 0)
        self.assertEqual(RECEIVED[0][1], "Bearer file-key")

    def test_command_line_key_still_works_with_a_warning(self):
        self.assertEqual(integration.main(["script", self.alert, "cli-key", self.url]), 0)
        self.assertEqual(RECEIVED[0][1], "Bearer cli-key")
        self.assertIn("visible in the process list", self.log())
        self.assertNotIn("cli-key", self.log())

    def test_no_key_and_no_url_are_refused(self):
        self.assertEqual(integration.main(["script", self.alert, "", self.url]), 1)
        self.assertIn("no API key", self.log())
        self.config(api_key="file-key")
        self.assertEqual(integration.main(["script", self.alert, "file-key-only"]), 1)
        self.assertIn("no hook URL", self.log())
        self.assertEqual(RECEIVED, [])


if __name__ == "__main__":
    unittest.main()
