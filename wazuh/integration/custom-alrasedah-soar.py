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
# and add to /var/ossec/etc/ossec.conf (no <api_key>: wazuh-integratord would pass it on the
# command line, where any local user sees it in the process list):
#   <integration>
#     <name>custom-alrasedah-soar.py</name>
#     <hook_url>https://soar.example.com</hook_url>
#     <level>7</level>
#     <alert_format>json</alert_format>
#   </integration>
#
# Settings in /var/ossec/etc/alrasedah-soar.json (root:wazuh, mode 640):
#   {
#     "api_key": "SOAR_API_KEY",     key of the SOAR user that creates the alerts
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


def is_url(value):
    return value.startswith("http://") or value.startswith("https://")


def parse_args(args):
    """wazuh-integratord runs <script> <alert file> <api key> <hook url> ...; without <api_key> in
    ossec.conf the key is empty or missing, so the hook URL is taken wherever it is."""
    rest = args[2:]
    hook_url = next((a for a in rest if is_url(a)), None)
    cli_key = next((a for a in rest[:1] if a and not is_url(a) and not a.startswith("-")), None)
    return args[1], cli_key, hook_url


def main(args):
    if len(args) < 3:
        log("usage: {} <alert file> [<api key>] <hook url>".format(args[0]))
        return 1
    alert_file, cli_key, hook_url = parse_args(args)
    try:
        with open(alert_file) as f:
            alert = json.load(f)
        config = load_config()
    except (OSError, ValueError) as error:
        log("cannot read input: {}".format(error))
        return 1
    if not hook_url:
        log("no hook URL: set <hook_url> in the integration block of ossec.conf")
        return 1
    # TH4-016: the key in the settings file wins; one given on the command line still works, with a warning
    api_key = config.get("api_key") or cli_key
    if not api_key:
        log("no API key: set api_key in {}".format(CONFIG_FILE))
        return 1
    if cli_key and not config.get("api_key"):
        log("warning: the API key comes from <api_key> in ossec.conf and is visible in the process list; "
            "move it to api_key in {} and remove <api_key>".format(CONFIG_FILE))
    return send(alert, api_key, hook_url, config)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
