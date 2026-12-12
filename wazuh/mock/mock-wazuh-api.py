#!/usr/bin/env python3
"""
Mock of the Wazuh server API (4.x) for demos and tests of the SOAR, without a Wazuh cluster.

It answers the endpoints the SOAR uses:
  POST /security/user/authenticate      basic auth -> JWT
  GET  /                                API information
  GET  /agents                          agent list (search, status, agents_list)
  GET  /manager/configuration           ?section=command
  PUT  /active-response                 ?agents_list=... -> affected / failed agents
and records every active response request:
  GET  /_mock/active-responses          requests received so far

Usage: mock-wazuh-api.py [port] [username] [password]   (default 55000 wazuh-wui wazuh)
"""
import base64
import json
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 55000
USERNAME = sys.argv[2] if len(sys.argv) > 2 else "wazuh-wui"
PASSWORD = sys.argv[3] if len(sys.argv) > 3 else "wazuh"

AGENTS = [
    {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active", "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "22.04.4 LTS"}, "version": "Wazuh v4.9.2", "group": [], "node_name": "node01"},
    {"id": "001", "name": "dc-01", "ip": "10.20.0.10", "status": "active", "os": {"name": "Microsoft Windows Server 2022 Standard", "platform": "windows", "version": "10.0.20348"}, "version": "Wazuh v4.9.2", "group": ["default", "windows", "domain-controllers"], "node_name": "node01"},
    {"id": "002", "name": "db-01", "ip": "10.20.1.20", "status": "active", "os": {"name": "Red Hat Enterprise Linux", "platform": "rhel", "version": "9.4"}, "version": "Wazuh v4.9.2", "group": ["default", "linux", "databases"], "node_name": "node01"},
    {"id": "003", "name": "web-02", "ip": "10.20.0.15", "status": "active", "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "22.04.4 LTS"}, "version": "Wazuh v4.9.2", "group": ["default", "linux", "dmz"], "node_name": "node01"},
    {"id": "004", "name": "web-01", "ip": "10.20.0.14", "status": "active", "os": {"name": "Ubuntu", "platform": "ubuntu", "version": "22.04.4 LTS"}, "version": "Wazuh v4.9.2", "group": ["default", "linux", "dmz"], "node_name": "node01"},
    {"id": "005", "name": "finance-laptop-07", "ip": "10.30.4.57", "status": "disconnected", "os": {"name": "Microsoft Windows 11 Pro", "platform": "windows", "version": "10.0.22631"}, "version": "Wazuh v4.8.1", "group": ["default", "windows", "workstations"], "node_name": "node01"},
    {"id": "006", "name": "mac-design-02", "ip": "10.30.5.12", "status": "active", "os": {"name": "macOS", "platform": "darwin", "version": "14.5"}, "version": "Wazuh v4.9.2", "group": ["default", "macos"], "node_name": "node01"},
]
COMMANDS = [
    {"name": "disable-account", "executable": "disable-account", "timeout_allowed": 1},
    {"name": "restart-wazuh", "executable": "restart-wazuh", "timeout_allowed": 0},
    {"name": "firewall-drop", "executable": "firewall-drop", "timeout_allowed": 1},
    {"name": "host-deny", "executable": "host-deny", "timeout_allowed": 1},
    {"name": "route-null", "executable": "route-null", "timeout_allowed": 1},
    {"name": "win_route-null", "executable": "route-null.exe", "timeout_allowed": 1},
    {"name": "netsh", "executable": "netsh.exe", "timeout_allowed": 1},
]
TOKENS = set()
ACTIVE_RESPONSES = []


def items(affected, failed=None, message=""):
    failed = failed or []
    return {
        "data": {"affected_items": affected, "total_affected_items": len(affected), "total_failed_items": len(failed), "failed_items": failed},
        "message": message,
        "error": 0 if not failed else (2 if not affected else 1),
    }


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def error(self, status, title, detail):
        self.reply(status, {"title": title, "detail": detail})

    def authorized(self):
        auth = self.headers.get("Authorization", "")
        return auth.startswith("Bearer ") and auth[7:] in TOKENS

    def route(self):
        url = urlparse(self.path)
        return url.path.rstrip("/") or "/", {k: v[-1] for k, v in parse_qs(url.query).items()}

    def do_POST(self):
        path, _ = self.route()
        if path == "/security/user/authenticate":
            auth = self.headers.get("Authorization", "")
            expected = "Basic " + base64.b64encode("{}:{}".format(USERNAME, PASSWORD).encode()).decode()
            if auth != expected:
                return self.error(401, "Unauthorized", "Invalid credentials")
            token = uuid.uuid4().hex
            TOKENS.add(token)
            return self.reply(200, {"data": {"token": token}, "error": 0})
        self.error(404, "Not Found", path)

    def do_GET(self):
        path, query = self.route()
        if path == "/_mock/active-responses":
            return self.reply(200, ACTIVE_RESPONSES)
        if not self.authorized():
            return self.error(401, "Unauthorized", "Invalid token")
        if path == "/":
            return self.reply(200, {"data": {"title": "Wazuh API REST", "api_version": "4.9.2", "revision": 40921, "hostname": "wazuh-manager", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")}, "error": 0})
        if path == "/agents":
            agents = AGENTS
            if "agents_list" in query:
                wanted = query["agents_list"].split(",")
                agents = [a for a in agents if a["id"] in wanted]
            if query.get("status"):
                agents = [a for a in agents if a["status"] in query["status"].split(",")]
            if query.get("search"):
                needle = query["search"].lower()
                agents = [a for a in agents if needle in json.dumps(a).lower()]
            now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - 30))
            return self.reply(200, items([dict(a, lastKeepAlive=now) for a in agents], message="All selected agents information was returned"))
        if path == "/manager/configuration" and query.get("section") == "command":
            return self.reply(200, items([{"command": COMMANDS}], message="Configuration was successfully read"))
        self.error(404, "Not Found", path)

    def do_PUT(self):
        path, query = self.route()
        if not self.authorized():
            return self.error(401, "Unauthorized", "Invalid token")
        if path != "/active-response":
            return self.error(404, "Not Found", path)
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if not body.get("command"):
            return self.error(400, "Bad Request", "command is required")
        targets = query["agents_list"].split(",") if query.get("agents_list") else [a["id"] for a in AGENTS]
        known = {a["id"]: a for a in AGENTS}
        affected, failed = [], []
        for agent_id in targets:
            agent = known.get(agent_id)
            if agent is None:
                failed.append({"error": {"code": 1701, "message": "Agent does not exist", "remediation": "Use GET /agents to find the agent ID"}, "id": [agent_id]})
            elif agent["status"] != "active":
                failed.append({"error": {"code": 1707, "message": "Cannot send request, agent is not active"}, "id": [agent_id]})
            else:
                affected.append(agent_id)
        ACTIVE_RESPONSES.append({"time": time.time(), "agents_list": targets, "body": body, "affected": affected, "failed": failed})
        message = "AR command was sent to all agents" if not failed else ("AR command was not sent to any agent" if not affected else "AR command was not sent to some agents")
        self.reply(200, items(affected, failed, message))

    def log_message(self, fmt, *args):
        sys.stderr.write("mock-wazuh %s\n" % (fmt % args))


if __name__ == "__main__":
    print("Mock Wazuh API on http://127.0.0.1:{} (user {})".format(PORT, USERNAME))
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
