<p align="center">
  <img src="frontend/app/images/alrasedah-symbol.svg" alt="Al-Rasedah Technology logo" width="120">
</p>

# Al-Rasedah SOAR

A Wazuh-first security incident response platform by [Al-Rasedah Technology](https://www.alrasedah.com.sa)
(الراصده التقنية), Wazuh Gold Partner in Saudi Arabia. It is built on TheHive 4.

- **Wazuh alerts become SOAR alerts.** An integratord script on the Wazuh manager forwards alerts. Each one
  arrives with a severity mapped from the rule level, MITRE ATT&CK and compliance details, observables
  (IP addresses, agent, users, file hashes and paths) and the Wazuh server, agent and rule it came from.
  High-level alerts can open a case at once.
- **Active response from the SOAR.** Analysts block an IP address, disable an account or restart an agent
  on Wazuh agents from an alert, a case, an observable or the **Wazuh response** page. Every response is
  recorded with the analyst, the agents, the justification and Wazuh's answer, and logged in the case.
- **Case management** from TheHive: cases, tasks, observables, TTPs, dashboards, Cortex and MISP connectors.

Set up the Wazuh side and the SOAR configuration with [wazuh/README.md](wazuh/README.md).

## Try it

### 1. Get the server

Either download it: on GitHub, open **Actions > Build Al-Rasedah SOAR**, pick the latest green run and
download **al-rasedah-soar** under *Artifacts*. GitHub wraps it in a zip: unzip it to get
`thehive4-4.1.24-1.zip`.

Or build it. You need JDK 11, [sbt](https://www.scala-sbt.org/download), Node.js and Python 3:

```bash
git clone --recurse-submodules -b claude/ecstatic-dirac-qhx4xs https://github.com/AlRasedah/TheHive.git
cd TheHive
npm install -g grunt-cli bower
sbt "thehive/Universal/packageBin"     # writes target/universal/thehive4-4.1.24-1.zip
```

### 2. Run it with a test Wazuh

The repository has a mock Wazuh API and a test configuration, so no Wazuh server is needed. From the
repository folder, in three terminals:

```bash
python3 wazuh/mock/mock-wazuh-api.py      # fake Wazuh API on port 55000, 7 demo agents
```

```bash
unzip thehive4-4.1.24-1.zip
thehive4-4.1.24-1/bin/thehive -Dconfig.file=wazuh/mock/test.conf
```

```bash
wazuh/mock/seed.sh     # once the server says "Listening for HTTP on /0.0.0.0:9000"
```

Open <http://127.0.0.1:9000> and sign in as `analyst@soc.local` / `Analyst-123`. You will find four Wazuh
alerts, one of them already turned into case #1. Open it and click **Wazuh response** to block the attacker's
IP on the agent. The **Wazuh response** page lists the agents and every response that was run. The commands
the mock received are at <http://127.0.0.1:55000/_mock/active-responses>.

The administrator account is `admin@thehive.local` / `secret`. Data is kept in
`thehive4-4.1.24-1/soar-test-data`: delete that folder to start over.

To connect a real Wazuh server instead, follow [wazuh/README.md](wazuh/README.md).

### Development

```bash
sbt "thehiveWazuh/test"    # connector tests
sbt compile
```

Packages are built as for TheHive 4 (`sbt Debian/packageBin`, `sbt Rpm/packageBin`, `sbt Docker/publishLocal`).

## License

Al-Rasedah SOAR is a modified version of [TheHive](https://github.com/TheHive-Project/TheHive)
(TheHive Project, 2016-2021), distributed under the [GNU AGPL v3](LICENSE). As the AGPL requires, users
of a running instance must be able to obtain its source code. The Al-Rasedah name and logo belong to
Al-Rasedah Technology for Business Solutions Co.
