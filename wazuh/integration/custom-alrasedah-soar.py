#!/var/ossec/framework/python/bin/python3
# Al-Rasedah SOAR integration for Wazuh (wazuh-integratord).
#
# Forwards Wazuh alerts to the SOAR, which turns them into alerts with observables and
# keeps the agent and rule so analysts can run active responses back on Wazuh agents.
#
# Install on the Wazuh manager:
#   cp custom-alrasedah-soar.py /var/ossec/integrations/
#   chown root:wazuh /var/ossec/integrations/custom-alrasedah-soar.py
#   chmod 750 /var/ossec/integrations/custom-alrasedah-soar.py
#
# and add to /var/ossec/etc/ossec.conf:
#   <integration>
#     <name>custom-alrasedah-soar.py</name>
#     <hook_url>https://soar.example.com</hook_url>
#     <api_key>SOAR_API_KEY</api_key>
#     <level>7</level>
#     <alert_format>json</alert_format>
#   </integration>
#
# Optional settings in /var/ossec/etc/alrasedah-soar.json:
#   {
#     "server": "wazuh-prod",        name of this Wazuh server in the SOAR configuration
#     "organisation": "soc",         SOAR organisation, when the API key user belongs to several
#     "ca_file": "/path/ca.pem",     CA bundle used to check the SOAR certificate
#     "verify_tls": true,            set to false only for tests
#     "timeout": 10                  seconds
#   }

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INTEGRATION = "alrasedah-soar"
WAZUH_PATH = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LOG_FILE = os.path.join(WAZUH_PATH, "logs", "integrations.log")
CONFIG_FILE = os.path.join(WAZUH_PATH, "etc", "alrasedah-soar.json")
ALERT_PATH = "/api/connector/wazuh/alert"
RETRIES = 3


def log(message):
    line = "{} {}: {}\n".format(time.strftime("%Y/%m/%d %H:%M:%S"), INTEGRATION, message)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def load_config():
    if not os.path.exists(CONFIG_FILE):
        return {}
    with open(CONFIG_FILE) as f:
        return json.load(f)


def endpoint(hook_url, config):
    url = hook_url.rstrip("/")
    if not url.endswith(ALERT_PATH):
        url += ALERT_PATH
    if config.get("server"):
        url += "?" + urllib.parse.urlencode({"server": config["server"]})
    return url


def tls_context(config):
    if config.get("verify_tls", True) is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=config.get("ca_file"))


def send(alert, api_key, hook_url, config):
    request = urllib.request.Request(
        endpoint(hook_url, config),
        data=json.dumps(alert).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + api_key},
    )
    if config.get("organisation"):
        request.add_header("X-Organisation", config["organisation"])

    context = tls_context(config) if request.full_url.startswith("https") else None
    for attempt in range(1, RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=config.get("timeout", 10), context=context) as response:
                result = json.loads(response.read().decode("utf-8") or "{}")
                log("alert {} -> {} {}".format(alert.get("id"), result.get("status"), result.get("alertId", "")))
                return 0
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", "replace")[:500]
            # 4xx: the SOAR refused the alert (bad key, bad organisation, level below minimum), do not retry
            if error.code < 500:
                log("alert {} refused: HTTP {} {}".format(alert.get("id"), error.code, body))
                return 1
            log("alert {} attempt {}: HTTP {} {}".format(alert.get("id"), attempt, error.code, body))
        except (urllib.error.URLError, OSError) as error:
            log("alert {} attempt {}: {}".format(alert.get("id"), attempt, error))
        time.sleep(2 ** attempt)
    return 2


def main(args):
    if len(args) < 4:
        log("usage: {} <alert file> <api key> <hook url>".format(args[0]))
        return 1
    alert_file, api_key, hook_url = args[1], args[2], args[3]
    try:
        with open(alert_file) as f:
            alert = json.load(f)
        config = load_config()
    except (OSError, ValueError) as error:
        log("cannot read input: {}".format(error))
        return 1
    return send(alert, api_key, hook_url, config)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
