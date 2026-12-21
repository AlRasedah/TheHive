#!/bin/bash
# Fills a fresh local Al-Rasedah SOAR with a test organisation, users and Wazuh alerts.
# Usage: wazuh/mock/seed.sh [SOAR URL]   (default http://127.0.0.1:9000)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
H="${1:-http://127.0.0.1:9000}"
JAR="$(mktemp)"; trap 'rm -f "$JAR"' EXIT
# TH4-009: requests signed in with the session cookie carry the XSRF token the page cookie holds
curl -sS -f -m 30 -c "$JAR" -H 'Accept: text/html' -o /dev/null "$H/"
TOKEN="$(awk '$6 == "THEHIVE-XSRF-TOKEN" { print $7 }' "$JAR")"
api() { curl -sS -f -m 30 -b "$JAR" -c "$JAR" -H 'Content-Type: application/json' -H "X-THEHIVE-XSRF-TOKEN: $TOKEN" "$@"; }

api -o /dev/null -d '{"user":"admin@thehive.local","password":"secret"}' "$H/api/v1/login"
api -o /dev/null -d '{"name":"SOC","description":"Test SOC"}' "$H/api/v1/organisation"
api -o /dev/null -d '{"login":"analyst@soc.local","name":"SOC Analyst","organisation":"SOC","profile":"org-admin"}' "$H/api/v1/user"
api -o /dev/null -d '{"password":"Analyst-123"}' "$H/api/v1/user/analyst@soc.local/password/set"
# A second analyst, to approve responses that need one (TH4-014), and a read-only user (TH4-016)
api -o /dev/null -d '{"login":"analyst2@soc.local","name":"Second Analyst","organisation":"SOC","profile":"analyst"}' "$H/api/v1/user"
api -o /dev/null -d '{"password":"Analyst2-123"}' "$H/api/v1/user/analyst2@soc.local/password/set"
api -o /dev/null -d '{"login":"viewer@soc.local","name":"Read-only","organisation":"SOC","profile":"read-only"}' "$H/api/v1/user"
api -o /dev/null -d '{"password":"Viewer-123"}' "$H/api/v1/user/viewer@soc.local/password/set"
api -o /dev/null -d '{"login":"wazuh@soc.local","name":"Wazuh integration","organisation":"SOC","profile":"analyst"}' "$H/api/v1/user"
KEY="$(api -X POST "$H/api/v1/user/wazuh@soc.local/key/renew")"

for f in demo-sshd demo-lsass demo-sqli demo-fim; do
  python3 "$HERE/../integration/custom-alrasedah-soar.py" "$HERE/$f.json" "$KEY" "$H"
done

echo
echo "Done. Sign in at $H as analyst@soc.local / Analyst-123"
echo "Second analyst: analyst2@soc.local / Analyst2-123; read-only: viewer@soc.local / Viewer-123"
echo "API key of the Wazuh integration user: $KEY"
