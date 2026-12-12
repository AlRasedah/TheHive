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

## Build

Requirements: JDK 11, sbt 1.4, Node.js and bower for the frontend. The `ScalliGraph` submodule is the
graph database layer of TheHive 4:

```bash
git submodule update --init   # or clone https://github.com/TheHive-Project/ScalliGraph at the pinned commit
sbt compile
sbt "thehiveWazuh/test"
```

Packages are built as for TheHive 4 (`sbt Debian/packageBin`, `sbt Rpm/packageBin`, `sbt Docker/publishLocal`).

## License

Al-Rasedah SOAR is a modified version of [TheHive](https://github.com/TheHive-Project/TheHive)
(TheHive Project, 2016-2021), distributed under the [GNU AGPL v3](LICENSE). As the AGPL requires, users
of a running instance must be able to obtain its source code. The Al-Rasedah name and logo belong to
Al-Rasedah Technology for Business Solutions Co.
