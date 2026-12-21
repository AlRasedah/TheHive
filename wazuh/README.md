# Al-Rasedah SOAR: Wazuh connector

Al-Rasedah SOAR is built on TheHive 4 and treats Wazuh as its first data source:

- **Alerts in.** The Wazuh manager forwards alerts to the SOAR with an integratord script. Each Wazuh alert
  becomes a SOAR alert with a severity mapped from the rule level, MITRE ATT&CK and compliance details,
  observables (source/destination IP, agent, users, FIM hashes and paths, Sysmon hashes, DNS queries)
  and tags that remember the Wazuh server, agent and rule.
- **Responses out.** Analysts run Wazuh active responses (block an IP, disable an account, restart an agent, …)
  from an alert, a case, an observable or the **Wazuh response** page. The SOAR calls the Wazuh server API,
  records every response (who, what, which agents, why, Wazuh's answer) and writes it into the case.

```
 Wazuh agents ──► Wazuh manager ──(integratord: custom-alrasedah-soar.py)──► SOAR  POST /api/connector/wazuh/alert
       ▲                 ▲                                                    │
       └─ active-response┴──────────── Wazuh server API :55000 ◄──────────────┘  PUT /active-response
```

## 1. Wazuh server API user for the SOAR

Create a dedicated API user with only what the SOAR needs. Run on the Wazuh manager with an admin token:

```bash
TOKEN=$(curl -sk -u wazuh-wui:<password> -X POST "https://localhost:55000/security/user/authenticate?raw=true")
API="https://localhost:55000"
H=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")

# What the SOAR may do: read agents, run active responses, read the command list
curl -sk "${H[@]}" -X POST "$API/security/policies" -d '{"name":"soar_agents","policy":{"actions":["agent:read","active-response:command"],"resources":["agent:id:*"],"effect":"allow"}}'
curl -sk "${H[@]}" -X POST "$API/security/policies" -d '{"name":"soar_manager","policy":{"actions":["manager:read"],"resources":["*:*:*"],"effect":"allow"}}'
curl -sk "${H[@]}" -X POST "$API/security/roles" -d '{"name":"soar"}'
curl -sk "${H[@]}" -X POST "$API/security/users" -d '{"username":"soar","password":"<strong password>"}'
# Then link them, with the IDs returned above:
#   POST /security/roles/<role_id>/policies?policy_ids=<id1>,<id2>
#   POST /security/users/<user_id>/roles?role_ids=<role_id>
```

To limit which endpoints a tenant's analysts can act on, scope the `agent:id:*` resource to agent IDs or
use `agent:group:<group>`; Wazuh refuses the other agents and the SOAR shows them as failed.

## 2. SOAR configuration

In `/etc/thehive/application.conf` (the connector is enabled by default):

```hocon
wazuh {
  servers = [
    {
      name = "wazuh-prod"                       # used as alert source; must match the integration "server" setting
      url = "https://wazuh-manager:55000"
      username = "soar"
      password = "<strong password>"
      dashboardUrl = "https://wazuh-dashboard"  # optional: link from each SOAR alert to the dashboard
      includedTheHiveOrganisations = ["soc"]    # organisations that may use this server ("*" for all)
      # Trust the Wazuh API certificate (self-signed by default):
      wsConfig.ssl.trustManager.stores = [{ type = "PEM", path = "/etc/thehive/wazuh-root-ca.pem" }]
    }
  ]
  alert {
    severity { medium = 7, high = 12, critical = 15 }   # Wazuh rule level thresholds
    minimumLevel = 3                                   # refuse noise below this level
    autoCaseLevel = 13                                 # open a case at once at this level (0: never)
    caseTemplate = "Wazuh incident"                    # optional
  }
}
```

The full list of settings, with the default active response catalog, is in
[`connector/src/main/resources/reference.conf`](connector/src/main/resources/reference.conf).
Several Wazuh servers can be declared (one per customer in an MSSP), each limited to its organisations.

### Active response catalog

Analysts can only run commands from `wazuh.activeResponse.commands` (unless `allowCustomCommand = true`).
Each entry gives the command sent to Wazuh and the alert field its script reads:

```hocon
{ name = "firewall-drop", label = "Block IP address (iptables)", command = "!firewall-drop", parameter = "srcip", platforms = ["linux"] }
```

A command starting with `!` runs the script of that name from the agent `active-response/bin` directory.
A command without `!` must be declared in the manager `ossec.conf` (`<command>` block). The value typed by the
analyst is validated (IP address or account name) and sent as `alert.data.<parameter>`, which is where the
default Wazuh scripts read it.

What reaches the script is checked first (TH4-015):

- `command` (in the catalog and for a custom command) is a script name: letters, digits, `.`, `_`, `-`
  and an optional leading `!`. No path, no `..`, no leading dot or dash. A catalog entry that breaks a rule
  is refused when the configuration is read or set.
- The value is an IP address for a parameter ending in `ip`, an account name for one ending in `user`
  (`CORP\jdoe`, `jdoe@corp`, `WS01$` and spaces are fine) and a plain token otherwise. None may start with
  a dash, so a script never reads it as an option.
- Arguments sent with the request (`arguments` in `POST /api/connector/wazuh/active-response`) are
  refused unless the catalog entry lists the patterns they must match in `allowedArguments` (whole-argument
  regular expressions). Even then, an argument holds no whitespace, quote or shell character, and at most
  16 are sent. The UI sends none; the default catalog allows none.

```hocon
{ name = "quarantine", command = "!quarantine", parameter = "hash", allowedArguments = ["--ttl=[0-9]{1,5}"] }
```

Responses run from the SOAR are one-shot `add` actions: Wazuh's API does not send the `delete` that lifts a
block. To make blocks expire, use the timeout of the `<active-response>` block on the manager, or run the
opposite action on the agent.

### Limits on a response

`wazuh.activeResponse.guardrails` in application.conf (not settable through the configuration API)
limits what one response may reach. A refused request is not sent to Wazuh and not counted:

| Setting | Default | Effect |
|---|---|---|
| `allowAllAgents` | `false` | a response on every agent at once is refused |
| `maxAgents` | `5` | most agents one response may name |
| `protectedAgents` | `[]` | agents never sent a response; `000` (the manager) always |
| `protectedCidrs` | `[]` | addresses never blocked; loopback, link-local (incl. 169.254.169.254), multicast, broadcast and the address of the Wazuh server the response goes through always. Add DNS servers, default gateways, domain controllers, the SOC network and the other Wazuh cluster nodes: the SOAR cannot know them |
| `protectedUsers` | `[]` | accounts never disabled; root, Administrator, SYSTEM, LocalSystem, krbtgt, wazuh and ossec always, also written `DOMAIN\name` or `name@domain` |
| `maxPerWindow`, `window` | `10`, `1 minute` | most responses an organisation may run within the window |

### Second-analyst approval

Some responses are not sent at once: they wait on the **Wazuh response** page, tab **Waiting for
approval**, until another analyst with `manageAction` approves them. The analyst who asked cannot
approve their own request, but can reject it. On approval the request is checked again against the
current catalog and limits, counted in the rate, sent, and recorded with both names (`_createdBy` and
`reviewedBy`) in the response history and the case task log. Settings, in
`wazuh.activeResponse.guardrails.approval`:

| Setting | Default | Effect |
|---|---|---|
| `commands` | `["disable-account", "restart-wazuh"]` | commands that always need a second analyst |
| `aboveAgents` | `1` | a response naming more agents than this needs one |
| `ttl` | `1 hour` | a request not approved in time expires (status `Expired`) |

A response on every agent always needs approval (and `allowAllAgents` must be on). API:
`POST /api/connector/wazuh/active-response` answers `202` with status `PendingApproval` for such a
request; `GET .../active-response/pending` lists them; `POST .../active-response/<id>/approve` and
`.../<id>/reject` take an optional `{"comment": "..."}`.

### Who can run a response

The `manageAction` permission ("Run responders") controls active responses, as it does for Cortex responders.
It is in the default `analyst` and `org-admin` profiles; remove it from a profile to make it read-only.
Listing agents, the command catalog, the manager's command list and the requests waiting for
approval also needs `manageAction` (TH4-016); a read-only user sees the server status and the
response history of their organisation only.

## 3. Forward Wazuh alerts to the SOAR

1. In the SOAR, create a user in the organisation that receives Wazuh alerts, with a profile that has
   `manageAlert` (for example `analyst`), and create an API key for it.
2. On the Wazuh manager, install the integration script:

   ```bash
   cp integration/custom-alrasedah-soar.py /var/ossec/integrations/
   chown root:wazuh /var/ossec/integrations/custom-alrasedah-soar.py
   chmod 750 /var/ossec/integrations/custom-alrasedah-soar.py
   ```

3. Put the API key in `/var/ossec/etc/alrasedah-soar.json`, owned by `root:wazuh`, mode 640. Do not use
   `<api_key>` in ossec.conf: `wazuh-integratord` passes it to the script on the command line, where any
   local user on the manager can read it in the process list. The script still accepts it there, and logs a
   warning.

   ```json
   {"api_key": "SOAR_API_KEY", "server": "wazuh-prod", "organisation": "soc", "ca_file": "/var/ossec/etc/soar-ca.pem"}
   ```

   ```bash
   chown root:wazuh /var/ossec/etc/alrasedah-soar.json
   chmod 640 /var/ossec/etc/alrasedah-soar.json
   ```

4. Add to `/var/ossec/etc/ossec.conf` and restart the manager (`systemctl restart wazuh-manager`):

   ```xml
   <integration>
     <name>custom-alrasedah-soar.py</name>
     <hook_url>https://soar.example.com</hook_url>
     <level>7</level>
     <alert_format>json</alert_format>
   </integration>
   ```

   `server` must match a `wazuh.servers` name when several are configured. Without it the SOAR uses the server
   named like the Wazuh manager, or the only one configured.

The script logs to `/var/ossec/logs/integrations.log`. The same Wazuh alert sent twice is not duplicated.

### Wazuh 5.0 findings

Wazuh 5.0 has no `wazuh-integratord`: findings land in the `wazuh-findings-v5-*` indices in the Wazuh
Common Schema (WCS). Forward them with an OpenSearch Alerting monitor whose webhook posts each finding to
`POST /api/connector/wazuh/alert` with the same API key, body `{"alert": <finding>}` (the finding itself or
the search hit with `_source`). The SOAR reads it as a 4.x alert:

| Wazuh 5.0 (WCS) | Read as |
|---|---|
| `wazuh.rule.id` (a UUID), `wazuh.rule.title` | rule ID and description |
| `wazuh.rule.level`: informational, low, medium, high, critical | level 3, 5, 8, 12, 15 (`minimumLevel` and severities apply as for 4.x) |
| `wazuh.agent.id` (a UUID), `.name`, `.host.ip` | agent |
| `wazuh.cluster.name` | manager name, used to pick the server |
| `source.ip`, `destination.ip`, `user.name`, `user.target.name`, `url.original` | source and destination IP, users, URL |
| `process.executable`, `process.command_line`, `process.hash.*`, `file.*`, `dns.question.name` | process, hashes, files, DNS query |
| `threat.technique.id`, `threat.tactic.name`, `attack.t*` rule tags | MITRE ATT&CK |
| `event.id` (else the hit's `_id`), `@timestamp`, `message` | alert reference, date, log |

Active response on Wazuh 5.0 (documents in the `wazuh-active-responses` index) is not in this connector yet:
responses go through the 4.x server API.

## API

All endpoints are under `/api/connector/wazuh` and use the SOAR authentication (session or API key).

| Method and path | Use |
|---|---|
| `POST /alert[?server=name]` | Import a raw Wazuh alert (`manageAlert`) |
| `GET /status`, `GET /servers` | Wazuh servers available to the organisation and their health |
| `GET /servers/{server}/agents?search=&status=` | Agents of a server |
| `GET /servers/{server}/commands` | Commands declared in the manager configuration |
| `GET /commands` | Active response catalog |
| `GET /context/{case\|alert\|observable}/{id}` | Wazuh server, agents, IP addresses and users found in that entity |
| `POST /active-response` | Run a response (`manageAction`), see below |
| `GET /active-response?contextId=&limit=` | Response history of the organisation |

```json
POST /api/connector/wazuh/active-response
{
  "server": "wazuh-prod",
  "command": "firewall-drop",
  "agents": ["002", "003"],
  "value": "203.0.113.45",
  "comment": "SSH brute force from this address",
  "contextType": "case",
  "contextId": "~41104"
}
```

## Try it without Wazuh

[`mock/mock-wazuh-api.py`](mock/mock-wazuh-api.py) imitates the Wazuh server API (authentication, agents,
active response) with a few demo agents. Start it with `python3 mock/mock-wazuh-api.py 55000 wazuh-wui wazuh`
and point a `wazuh.servers` entry to `http://127.0.0.1:55000`.
