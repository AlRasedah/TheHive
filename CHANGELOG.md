# Change Log

## Al-Rasedah SOAR on TheHive 4.1.24: one base branch (2026-12-22, unreleased)

Branch `claude/alrasedah-thehive-4.1.24-*`, made from `main` (stock TheHive 4.1.24, `d390a03`)
instead of the prototype branch `claude/ecstatic-dirac-qhx4xs`. It is the branch to build from and
to continue on; the `claude/th4-phase*` branches stay for reference.

### Read this before upgrading

- Nothing to do compared with the Phase 7 branch: the code is the same (the trees are identical
  before this entry), plus the About page link and the image fix below.

### Added

- About page: a **Source code** link to this repository, next to the TheHive Project credit and
  the AGPL-V3 link. AGPL section 13 asks a modified version used over a network to offer its
  source to its users.

### Fixed

- **The images had no `/data`**, the folder TheHive's entrypoint puts its database, index and
  attachments in (`/data/db`, `/data/index`, `/data/files`). With a volume mounted there, Docker
  made it owned by root, and TheHive, running as `thehive` (uid 1000), stopped with "Failed to
  create directory /data/db for local storage". Both Dockerfiles (`package/docker/Dockerfile`,
  `Dockerfile.stage`) now create `/data` owned by `thehive`, as the stock
  `thehiveproject/thehive4` image did, with the same uid, so a volume made by the stock image
  is still writable. Found by running the wazuh-thehive-soar stack on this image; the Phase 6
  and 7 image checks started TheHive without a volume.

### Changed

- History, from stock 4.1.24:
  1. Al-Rasedah name and look (fonts, favicons, symbol, stylesheet, header, sign-in, maintenance
     and About pages). TheHive's `LICENSE` (AGPL-3.0) and the "Based on TheHive Project" credit
     on the sign-in and About pages are kept.
  2. The Wazuh connector (alert ingest, active response) with its UI.
  3. Integration script, mock Wazuh API, docs and build workflow.
  4. The prototype's CHANGELOG entry.
  5. The TH4 audit fixes, Phases 1 to 7, one commit per fix or phase, unchanged (14 commits).
  Steps 1 to 4 are the prototype's six commits regrouped by topic; with them the tree is the
  prototype's exactly, so no change of the prototype is lost or added.

### How it was verified

- The tree after step 4 is identical to `claude/ecstatic-dirac-qhx4xs`, and after step 5 to
  `claude/th4-phase7-179789602819954` (`git rev-parse <ref>^{tree}`), so the test results of the
  phases apply as they are: core 260, Wazuh 41, Cortex 20, MISP 8, client 13.
- The image from `Dockerfile.stage`, with an empty named volume at `/data`, read-only root
  file system and no capabilities, as wazuh-thehive-soar runs it: TheHive creates its database
  and starts. Before the fix it stopped with the error above.

## TheHive 4 audit, Phase 7: what the audit's phased plan asked for beyond the findings (2026-12-21, unreleased)

Branch `claude/th4-phase7-*`, on top of the Phase 6 branch (it contains the Phase 1 to 6 fixes).
The audit's plan (part 4 of the request) arrived after Phases 1 to 6; these are the points of it
they did not cover.

### Read this before upgrading

- **The Docker image moves to Ubuntu 24.04** (`eclipse-temurin:11-jre-noble`, build stage
  `11-jdk-noble`) as the plan asks; Phase 6 used 22.04. The image's default `ubuntu` user (uid
  1000) is removed so that `thehive` keeps uid 1000.
- **Wazuh 5.0 findings are accepted** on `POST /api/connector/wazuh/alert` (see the connector
  README, "Wazuh 5.0 findings"). Nothing changes for 4.x alerts.
- Run `bower install` after pulling: the frontend takes DOMPurify 3.

### Added

- **Wazuh 5.0 findings (WCS)**: `WcsNormaliser` reads a Wazuh Common Schema finding (UUID rule and
  agent IDs, level words, `source.*`, `user.*`, `process.*`, `file.*`, `url.*`, `threat.*`) as a 4.x
  alert, so it gives the same alert, tags, observables and response tags. Ported from
  `normalize_wazuh_alert` in wazuh-thehive-soar for the fields TheHive uses.
- **CI: no Critical vulnerability in the image.** A new `image-scan` job in
  `.github/workflows/build-soar.yml` builds the server and the image and fails on any Critical
  Trivy finding (Trivy 0.77.0, pinned); High findings are listed without failing. Exceptions go in
  `.trivyignore` with their reason (empty).

### Changed

- **TH4-012, second layer**: Markdown rendering goes through DOMPurify 3.5 (forms, inputs,
  iframes, SVG, MathML, `style`, event handlers and `javascript:`/`data:` URLs removed) before
  Angular's `$sanitize`. Links keep `rel="nofollow noopener noreferrer"`.

### Not changed

- **ScalliGraph is not vendored into the AlRasedah organisation** (plan, Phase 1). That needs a
  new repository and the submodule pointed to it; it was not done without the owner's word. It
  is what unblocks bcprov-jdk18on and the LDAP `useSSL` default.
- **Active response on Wazuh 5.0** (documents in `wazuh-active-responses` on the indexer) is not in
  the connector: it needs an indexer client and credentials. Responses use the 4.x server API.

### How it was verified

- `sbt thehiveWazuh/test`: 41 tests pass (35 before). New `WcsNormaliserTest`: a 4.x alert is left
  unchanged; rule UUID, level word, agent UUID, agent IP, manager name and MITRE IDs are read; every
  level word maps; the alert, tags and observables (IP, agent, user, URL, process hash) match the
  4.x path; a log line holding three backticks stays inside its code block; a bare finding (no
  `_source`) is read too.
- The staged server with the mock Wazuh API: the fixture finding posted to
  `/api/connector/wazuh/alert` with the integration user's key gives `created`, severity 3, 7
  observables, and the tags `wazuh:rule`/`wazuh:agent-id` with the UUIDs and `wazuh:mitre` T1078,
  T1110, T1110.001.
- `grunt build` and `thehive/stage`: the frontend JAR holds DOMPurify and the new decorator. In
  Chromium, a case description with an `onerror` image, an `onload` SVG, a password form, an
  iframe, a fixed-position overlay and `javascript:`/`data:` links renders with none of these as
  elements and none of the payloads run; bold text and the safe link (with `noopener`) render.
  marked's own escaping already shows that raw HTML as text; DOMPurify is the layer behind it.
- `docker build -f package/docker/Dockerfile.stage`: Ubuntu 24.04.5, OpenJDK 11.0.33, runs as
  `thehive` (uid 1000).
- **Not run here: the Trivy scan.** Its database could not be fetched from this environment (the
  GitHub registry's download host is not allowed, and the public.ecr.aws mirror answered "data
  limit exceeded"). The CI job has not run either: GitHub Actions is blocked by the account's
  billing. Whether the image has zero Critical findings today is therefore not known.

## TheHive 4 audit, Phase 6: vulnerable libraries and the runtime image (2026-12-21, unreleased)

Branch `claude/th4-phase6-*`, on top of the Phase 5 branch (it contains the Phase 1 to 5 fixes).
Covers TH4-017 to TH4-021.

### Read this before upgrading

- **The packaged server no longer contains the HDFS and Cassandra backends.** Their libraries held
  most of the known vulnerabilities of the old image (TH4-017 to TH4-020). BerkeleyDB or the
  in-memory database, Lucene or Elasticsearch indexes, and local or S3 attachment storage work as
  before. With `storage.provider = hdfs` or `db.janusgraph.storage.backend = cql` the server now
  stops at start with a message saying so. To package them again, build with the environment
  variable `THEHIVE_FULL_BACKENDS=1` set (the vulnerable libraries then come back too).
- **Play 2.8.22** instead of 2.8.13 (sbt plugin), and with it Akka 2.6.21.
- **The Docker image runs on Eclipse Temurin 11 (Ubuntu 22.04)** instead of OpenJDK 8 on Debian 11
  (TH4-021), as user `thehive` (uid 1000). `package/docker/Dockerfile` builds the server from these
  sources; the new `package/docker/Dockerfile.stage` packages a server already built with
  `sbt thehive/stage`. If you run the container with a read-only root file system, make
  `/var/log/thehive` writable (a volume or tmpfs), or the log file cannot be opened (logs still go
  to the console).

### Fixed

- **TH4-017 / TH4-018** (critical): commons-text 1.10.0 (CVE-2022-42889, Text4Shell),
  jackson-databind 2.12.7.1 with jackson-module-scala 2.12.7 (CVE-2022-42003, CVE-2022-42004).
  snakeyaml (CVE-2022-1471), commons-configuration2 (CVE-2022-33980) and jackson-mapper-asl 1.9.13
  are no longer in the package (snakeyaml is 1.33 where tests still pull it). The versions are set
  for every project in `project/SecurityUpdates.scala`, because the ScalliGraph submodule sets
  older ones build-wide and those used to win.
- **TH4-019** (high): Play 2.8.22, logback 1.2.13 in the server (CVE-2023-6378), bcprov-jdk15on 1.70,
  zip4j 2.11.5 (CVE-2023-22899).
- **TH4-020** (high): netty 4.0.56 (end of life), Jetty 9.4.43, nimbus-jose-jwt 9.8.1,
  json-smart 2.4.7, commons-compress 1.21, hadoop 3.3.2, ZooKeeper 3.5.6, Groovy, the DataStax
  driver and c3p0 are no longer in the package (`project/UnusedBackends.scala`). `lib/` went from
  319 JARs (194 MB) to 204 (133 MB).
- **TH4-021** (high): the image moves to Temurin 11 on Ubuntu 22.04 with the distribution's
  updates applied at build time, and the server files belong to root and cannot be changed by the
  user it runs as.
- The image's entrypoint printed the Cassandra password in the container log; it now prints only
  the user name.

### Not changed

- **BouncyCastle** stays on the jdk15on line (1.70, its last release). The 2023-2024 fixes are only
  in bcprov-jdk18on, whose API drops two calls that ScalliGraph's PKI authentication uses: that
  needs a change in the submodule.
- **akka-http** stays 10.1.15: Play 2.8 is built on that line; moving needs Play 2.9 or later.
- **commons-configuration 1.10** stays: JanusGraph needs it.
- The image is not rebuilt by this repository's CI; build it with one of the two Dockerfiles.

### How it was verified

- `sbt thehiveCore/test thehiveWazuh/test thehiveCortex/test thehiveMisp/test clientCommon/test`
  (Java 11): 260 (16 pending), 35, 20, 8 and 13 tests pass, including the new
  `TheHiveModuleBackendTest` (a backend whose library is missing is refused with the message).
- `sbt thehive/stage`: `lib/` holds play 2.8.22, logback 1.2.13, jackson-databind 2.12.7.1,
  commons-text 1.10.0, bcprov-jdk15on 1.70, zip4j 2.11.5, and no hadoop, ZooKeeper, Jetty, netty,
  Groovy, Cassandra, c3p0, snakeyaml, nimbus, json-smart, commons-configuration2, commons-compress
  or jackson-mapper-asl JAR.
- The staged server with the mock Wazuh API: starts with no missing-class error, `seed.sh` runs,
  agents are listed for an analyst (403 for the read-only user), a case is created (201); the
  Phase 5 UI script (three users, approval, history) and the Phase 3 UI script (login, alerts,
  Markdown, avatar, Wazuh page, CSRF) pass; a file observable downloads as an encrypted ZIP that
  opens with the password `malware` (zip4j 2.11.5).
- With `db.janusgraph.storage.backend = cql`, and with `storage.provider = hdfs`, the staged server
  stops at start with the "not available in this build" message.
- `docker build -f package/docker/Dockerfile.stage`: OpenJDK 11.0.33 on Ubuntu 22.04.5, runs as
  `thehive` (uid 1000), 204 JARs; started with `--read-only` it answers `/api/status` (200). The
  first build showed that `bin/thehive` was not executable for that user; both Dockerfiles now set
  the permissions. `package/docker/Dockerfile` (build from source) was not built here.
- On the way: with logback 1.2.13 on its test classpath, the Cortex connector suite hung at start
  (3 runs out of 3; it passes without it, bisected over the pinned libraries). logback 1.2.13 is
  therefore set for the packaged server only; the connectors' test classpaths keep the version
  ScalliGraph sets.

## TheHive 4 audit, Phase 5: rest of TH4-014 and TH4-016 (2026-12-21, unreleased)

Branch `claude/th4-phase5-*`, on top of the Phase 4 branch (it contains the Phase 1 to 4 fixes).
The audit's part 3 gave the details these complete.

### Read this before upgrading

- **Some active responses now wait for a second analyst** (TH4-014): `disable-account` and
  `restart-wazuh`, any response naming more than one agent, and any response on every agent.
  They are recorded with status `PendingApproval` and are sent only when another analyst with
  `manageAction` approves them on **Wazuh response > Waiting for approval**. The API answers `202`
  instead of `201` for them. Change the list, the agent count and the 1-hour expiry under
  `wazuh.activeResponse.guardrails.approval` in application.conf; set `commands = []` and a high
  `aboveAgents` to turn it off (a response on every agent still needs approval).
- **Read-only users can no longer list Wazuh agents, the command catalog or the manager's
  commands** (TH4-016): these need `manageAction`. They still see the server status and the
  response history.
- The database schema of the Wazuh connector gets a `reviewedBy` property on its first start
  (schema version 2); nothing else changes in stored data.

### Fixed

- **TH4-014** (critical, the parts not covered by Phase 1):
  - Four-eyes approval, as in the Python SOAR: the analyst who asked cannot approve (403), but can
    reject. On approval the request is checked again against the current catalog, guardrails and
    rate before it is sent; two approvals of the same request cannot both send it. The response
    history, the case task log and the API show who asked and who reviewed it. A request not
    approved within the ttl is `Expired` and can no longer be approved.
  - `krbtgt` and `LocalSystem` join the accounts never disabled, and every protected account is
    also matched as `DOMAIN\name` and `name@domain` (`CORP\krbtgt`, `administrator@corp.local`).
  - The address of the Wazuh server a response goes through is never blocked. Gateways, DNS
    servers and domain controllers cannot be known by the SOAR: they stay a `protectedCidrs` entry
    (the README says so).
- **TH4-016** (medium):
  - `GET /api/connector/wazuh/servers/<server>/agents`, `.../servers/<server>/commands` and
    `.../commands` need `manageAction`; the Wazuh page tells a read-only user so instead of
    failing.
  - The alert description put `full_log` and the event data in a three-backtick block, which a
    log line holding three backticks closed: the rest of the line was rendered as Markdown.
    The fence is now longer than any run of backticks in the content.

### Added

- `GET /api/connector/wazuh/active-response/pending`,
  `POST .../active-response/<id>/approve` and `.../<id>/reject` (optional `{"comment": ...}`).
- **Waiting for approval** tab on the Wazuh page; the response dialog says when a request waits.
- `wazuh/mock/seed.sh` creates a second analyst (`analyst2@soc.local`) and a read-only user
  (`viewer@soc.local`) for testing these.

### How it was verified

- `sbt thehiveWazuh/test`: 35 tests pass (26 before). New: approval end to end against a
  stand-in Wazuh API on 127.0.0.1 (single-agent block sent at once; high-impact and
  multi-agent responses held and listed; requester refused; second analyst approves, one
  request reaches the API, a second approval is refused; requester rejects and nothing is sent;
  guardrails apply to held requests), expiry, krbtgt and domain forms, the manager address, when
  approval is needed, and the code fence.
- `grunt build` and `thehive/stage`, then the staged server with the mock Wazuh API and
  `seed.sh`, driven in Chromium: analyst 1 asks to disable `jdoe` on agent 001 and sees
  "Waiting for approval", with the approve button off and a 403 from the API; `CORP\krbtgt` is
  refused (403); analyst 2 approves with a note, the mock API logs one
  `PUT /active-response?agents_list=001` (none before), and the history shows `Success` and
  "Reviewed by analyst2@soc.local"; the read-only user gets 403 on agents and commands and 200 on
  the history. An alert whose `full_log` holds backtick fences, an `<img onerror>`, a
  `javascript:` link and bold text shows them as text in the log block.
- Not run: the schema upgrade on a database made by an earlier build (only on a new one);
  the operation is TheHive's own `addProperty`.

## TheHive 4 audit, Phase 4: low finding in the fork (2026-12-21, unreleased)

Branch `claude/th4-phase4-*`, on top of the Phase 3 branch (it contains the Phase 1 to 3 fixes).

### Fixed

- **TH4-022** (low):
  - The build fetched from `https://dl.bintray.com/thehive-project/maven/`, a repository host
    shut down in 2021: whoever serves that name could supply build dependencies. The resolver
    comes from the ScalliGraph submodule (the public TheHive-Project repository, not changed
    here); `project/NoBintray.scala`, an sbt plugin on every project, drops it.
  - `saveSvgAsPng.js` (dashboard chart export) treated an image URL as internal when it merely
    contained TheHive's host name (`https://evil.example/?h=thehive.local`,
    `https://thehive.local.evil.example/`). It compares origins now.

### Not changed

- The "nav host" part of TH4-022: its details were not received, and nothing in the navigation
  code builds links from the request host. It needs the finding's file and line.

### How it was verified

- `sbt "show <project>/resolvers"` lists no Bintray resolver for scalligraph, thehive or the Wazuh
  connector; `sbt update Test/compile` resolves and compiles every project without it.
- `isExternal` run in Chromium on a page at `http://thehive.local:9000`: same-origin, relative and
  `data:` URLs internal; a URL with the host in its query, a look-alike host, another scheme and
  another host external. The previous version got three of those seven wrong.
- `grunt build` succeeds.

## TheHive 4 audit, Phase 3: medium findings in the fork (2026-12-21, unreleased)

Branch `claude/th4-phase3-*`, on top of the Phase 2 branch (it contains the Phase 1 and 2 fixes).

### Read this before upgrading

- **Requests signed in with the session cookie need the XSRF token** (TH4-009). TheHive's pages
  already send it (`X-THEHIVE-XSRF-TOKEN`, from the `THEHIVE-XSRF-TOKEN` cookie the first page
  sets). Scripts that sign in with `/api/login` and a cookie jar must send it too, as
  `wazuh/mock/seed.sh` now does. API key requests (no cookie) are not checked. The session cookie
  is `HttpOnly` and `SameSite=Strict`; behind HTTPS, also set `play.http.session.secure = true` and
  `play.filters.csrf.cookie.secure = true`.
- **Every response carries security headers** (TH4-009): a Content-Security-Policy (scripts,
  styles, images and connections from TheHive itself only; no framing; no plugins),
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`. A page that embeds TheHive in
  a frame stops working. Change them under `play.filters.headers` in application.conf.
- **Avatars are PNG, JPEG, GIF or WebP images of at most 1 MiB** (TH4-010). Others are refused
  with 400. An avatar stored before (an SVG, say) is served as `application/octet-stream`.
- **Attachment ZIPs use AES-256** (TH4-011). 7-Zip, recent unzip and most tools open them; the
  Windows Explorer ZIP folder does not. `datastore.attachment.zipEncryption = zipcrypto` brings
  back the old, broken encryption.
- **MISP attachments over 50 MiB are skipped** (TH4-011), with an error in the log;
  `misp.attachment.maxSize` changes the limit.
- **The log level API refuses OFF, ALL and unknown levels** (TH4-011) and records every change.
- **Move the API key of the Wazuh integration out of ossec.conf** (TH4-016): put it in
  `/var/ossec/etc/alrasedah-soar.json` as `"api_key"` (root:wazuh, mode 640) and remove `<api_key>`.
  A key on the command line still works, with a warning in `integrations.log`.

### Fixed

- **TH4-009** (medium): no Content-Security-Policy, X-Frame-Options or nosniff header, and no
  cross-site request forgery check (`play.filters.enabled = []`), with a `SameSite=Lax` session
  cookie. `thehive/conf/play/reference-overrides.conf` now enables Play's `CSRFFilter`
  (requests carrying a cookie must send the token) and `SecurityHeadersFilter`, and sets the
  session cookie `HttpOnly` and `SameSite=Strict`. The policy allows `'unsafe-eval'` (AngularJS
  expressions), inline styles and `blob:` workers (Ace), as the UI needs them. The same settings
  were in the SOAR's Phase 0 application.conf; they are now TheHive's defaults.
- **TH4-010** (medium): `PATCH /api/v1/user/{id}` decoded any Base64 as the avatar, with no size
  limit (bad Base64 gave a 500), and stored it as `image/jpeg`; an avatar uploaded when a user is
  created kept the uploader's content type, so an `image/svg+xml` avatar ran scripts from
  TheHive's origin when opened. `AvatarImage` checks the size before decoding, refuses bad
  Base64, and takes the type from the first bytes (PNG, JPEG, GIF, WebP; no SVG or HTML).
  `GET /api/v1/user/{id}/avatar` serves only those types, with `default-src 'none'; sandbox`.
- **TH4-011** (medium):
  - `GET /api/v0/datastorezip/{id}` encrypted with PKWARE ZipCrypto, which known-plaintext
    attacks break. It uses AES-256 (`datastore.attachment.zipEncryption`).
  - `POST /api/v1/admin/log/set/{logger}/{level}` (platform administrators) could set any
    logger, the root one included, to `OFF`, read an unknown level as `INFO`, and left no trace.
    It accepts TRACE, DEBUG, INFO, WARN and ERROR, refuses changes to the
    `org.thp.thehive.security` logger, and logs each change there at WARN with the user, the
    logger, the new and the previous level. That logger keeps level INFO, so changing a parent
    does not hide the record.
  - The MISP import wrote attachments of any size to a temporary file. It stops at
    `misp.attachment.maxSize` (50 MiB), deletes the file and skips the attribute.
- **TH4-016** (medium):
  - Active responses accepted only agent IDs of 3 to 8 digits. They also accept the UUIDs that
    identify agents from Wazuh 5.0, in any case; `protectedAgents` matches them in any case too.
  - `wazuh-integratord` passes `<api_key>` to the integration script on its command line,
    readable by any local user on the manager. `custom-alrasedah-soar.py` reads the key from
    `alrasedah-soar.json`, finds the hook URL whether the key argument is there, empty or
    missing, and warns when the key comes from the command line. `wazuh/README.md` shows the
    new setup.

### Not changed

- The CSP keeps `'unsafe-eval'` and `'unsafe-inline'` styles: AngularJS 1.x and the Ace editor
  need them. Removing them means `ng-csp` mode and checking every view.
- The attachment ZIP password stays `malware` (`datastore.attachment.password`). It only keeps
  antivirus software from deleting samples; it is not a secret.

### How it was verified

- `HttpFiltersTest` (new, 6 tests), on Play's own configuration loading: both filters enabled;
  CSP, frame, nosniff and referrer headers on a page; a stricter header an action sets is kept;
  POST and DELETE with the session cookie and no token refused; the token the first page sets
  accepted, a forged one refused; API key requests and GETs not checked.
- `AvatarImageTest` (new, 4 tests) and `UserCtrlTest`: types from magic bytes, an SVG uploaded as
  `image/png` refused, a JPEG uploaded as `image/svg+xml` stored as JPEG, over 1 MiB refused before
  decoding, bad Base64 a 400; the avatar served as `image/png` with the sandbox policy.
- `AttachmentCtrlTest`: the ZIP entry is AES with a 256-bit key and opens with the password.
  `AdminCtrlLogLevelTest` (new): OFF, ALL, unknown levels and the security logger refused with
  nothing changed or logged; ROOT and a package changed and recorded at WARN with the user; a
  user without `managePlatform` gets 403. `MispAttachmentLimitTest` (new): with a 16-byte limit,
  a 17-byte attachment is refused with the limit named, a 16-byte one imported.
- `ActiveResponseInputTest` and `ActiveResponseGuardTest`: agent IDs and UUIDs, a protected UUID
  in another case. `wazuh/integration/test_custom_alrasedah_soar.py` (new, 5 tests, local HTTP
  server): key from the settings file with the key argument empty or missing, settings file over
  command line, command line key with a warning that does not print it, no key or no URL refused.
- Full suites, all passing: thehiveCore 258 (16 pending, as before), Wazuh connector 26, Cortex
  connector 20, MISP connector 8, client-common 13.
- On a server built from this branch (`sbt thehive/stage`, Java 11, `wazuh/mock/test.conf`, mock
  Wazuh API): `seed.sh` signs in with the token and the integration creates four alerts with the
  API key; the first page sets the token cookie and the security headers; the session cookie is
  `HttpOnly; SameSite=Strict`; a cookie POST without the token gets 403, an API key POST 201. In
  Chromium, signed in through the form: the alert list, a new case created from the form (its
  Markdown rendered, a `python` block highlighted, the link with `noopener`, an `onerror` payload
  shown as text), the Wazuh page with its agents from the mock, a PNG avatar accepted and an SVG
  refused; no CSP violation or script error. An active response through the session ran on agent
  003; with arguments it was refused; a UUID agent ID reached Wazuh.

## TheHive 4 audit, Phase 2: high findings in the fork (2026-12-21, unreleased)

Branch `claude/th4-phase2-*`, on top of the Phase 1 branch (it contains the Phase 1 fixes).

### Read this before upgrading

- **Outgoing requests are checked** (TH4-005). Webhooks, Mattermost, Cortex, MISP and Wazuh
  clients refuse link-local addresses (169.254.0.0/16 with the cloud metadata service,
  fe80::/10), the unspecified address, multicast and broadcast, and loopback unless
  `thehive.outbound.allowLoopback = true`. Private networks stay reachable. Redirects are
  not followed, and `ssl.loose.acceptAnyCertificate` / `disableHostnameVerification` are
  ignored, unless application.conf sets `thehive.outbound.followRedirects` or
  `thehive.outbound.allowInsecureTls`. `thehive.outbound.deniedCidrs` refuses more blocks
  and `thehive.outbound.allowedHosts`, when set, is the only list of hosts allowed. A Cortex
  or MISP server on `localhost` needs `allowLoopback`.
- **`/api/status` and `/api/v1/status` say less to callers who are not signed in**
  (TH4-006): only the sign-in settings (`authType`, `capabilities`, `ssoAutoLogin`,
  `pollingDuration`, `freeTagDefaultColour`). Versions, connectors, schema status and the
  attachment ZIP password are for signed-in users, the Akka cluster state for platform
  administrators. The frontend reads the status again after sign-in.
- **Sign-in is locked after 5 wrong passwords for 15 minutes** (TH4-007), unless
  `auth.providers.local.maxAttempts` (0 turns it off) or `resetAfter` say otherwise. A locked
  account gets the same answer as a wrong password. MFA allows 5 wrong codes per user in 5
  minutes, and a code is accepted once.
- **Users created on single sign-on are read-only and need an organisation** (TH4-007): when
  the identity provider sends no profile or organisation, `user.autoCreateDefaults` applies
  (profile `read-only`, no organisation, so no user is created). Before, such users got
  `user.defaults` (the admin profile in the admin organisation).
- **Active response requests are checked more strictly** (TH4-015). Arguments sent with a
  request are refused unless the catalog entry lists the patterns they must match in the new
  `allowedArguments` setting (the UI sends none). Command names, catalog or custom, must be
  script names; a catalog entry with a path, a shell character or a bad pattern is refused
  when the configuration is read or set. A value never starts with a dash.
- **Frontend libraries are newer** (TH4-013). Run `bower install` again after pulling, before
  `grunt build`. jQuery UI now comes from the npm registry
  (`registry.npmjs.org/jquery-ui/-/jquery-ui-1.13.3.tgz`), as bower's registry stops at
  1.12.1, so the build host needs to reach registry.npmjs.org. highlight.js is a separate
  file in the build (`scripts/highlight.*.js`).
- **API keys and TOTP secrets created from now on use SecureRandom** (TH4-004). Keys and
  secrets created before stay valid; renew API keys and re-enrol MFA to replace them.

### Fixed

- **TH4-004** (high): API keys (`LocalKeyAuthSrv`), TOTP secrets (`TOTPAuthSrv`) and stream
  IDs (`StreamSrv`) came from `scala.util.Random`, whose 48-bit state a few outputs give
  away. They now come from `SecureRandom` (`SecureRandomBytes`).
- **TH4-005** (high): `ProxyWS`, the HTTP client of every webhook and connector, connected
  to any address, followed redirects and let configuration turn off certificate checks.
  `OutboundPolicy` (client-common, read from application.conf only) checks each URL and
  every address its host resolves to; `ProxyWS.harden` drops redirects and the loose TLS
  settings unless allowed. The offline migration tool keeps a permissive policy for the
  Elasticsearch URL its operator gives. The address-block helper `Cidr` moved to
  client-common and the Wazuh guardrails (TH4-014) use it. Not covered: a DNS server that
  answers differently when the HTTP client resolves again (use `allowedHosts`).
  A refused URL fails the request when it runs, with `OutboundDenied` and no connection, and does not
  throw when the request is built: with the first version of this fix, a Wazuh server on a refused
  address stopped TheHive from starting, because the connector checks its servers from its
  constructor. `wazuh/mock/test.conf` sets `allowLoopback` for the local mock Wazuh API.
- **TH4-006** (high): the status endpoints gave anyone the attachment ZIP password
  (`datastore.attachment.password`), versions, connectors, schema status and the Akka
  cluster addresses. `StatusAccess` serves the public part to callers who are not signed in.
  The SOAR's Phase 0 proxy stub stays in place until the stack builds TheHive from this fork.

- **TH4-007** (high, in part):
  - `LocalPasswordAuthProvider` turns the lockout on by default (5 attempts, 15 minutes).
  - `LocalPasswordAuthSrv` and both authentication controllers refuse a locked account
    before any password check, with the wrong-password answer (it said "Your account is
    locked" only after a right password: a password oracle).
  - `TOTPAuthSrv` limits wrong codes (`TotpGuard`, 5 per user in 5 minutes) and refuses a
    code of a step already used (replay within the 90-second window).
  - `LocalUserSrv.createUser` uses `user.autoCreateDefaults` (read-only, no organisation).

- **TH4-008** (high):
  - `DELETE /api/connector/misp/alert` (`MispCtrl.cleanMispAlerts`, deletes every MISP
    alert of the organisation) needs `manageAlert`; any signed-in user could run it.
  - Organisation configuration (`organisationGet`, `organisationList`) masks secret values
    (passwords, tokens, API keys, `auth` blocks, at any depth) for members without
    `manageConfig` (`SecretRedaction`). Members who can change it see the values.
  - Setting global, user or organisation configuration logs the path only, not the value.

- **TH4-012** (high): Markdown (alert, case and observable descriptions, task logs) was
  rendered with marked 0.3.19's deprecated `sanitize` option only, and links opened in a
  new tab without `noopener`. The `marked` decorator in `app/scripts/app.js` now passes
  every rendering through Angular's `$sanitize` too (scripts, event handlers, styles and
  `javascript:`/`data:` URLs dropped, formatting kept), and links get
  `rel="nofollow noopener noreferrer"`.

- **TH4-013** (high): the frontend shipped libraries with known flaws. `bower.json` now takes
  Angular 1.8.3 (all `angular-*` modules, from 1.7.8), jQuery 3.7+ (3.8.0 installed, from
  3.4.1: CVE-2020-11022/11023), underscore 1.13.6+ (1.13.8 installed: CVE-2021-23358),
  moment 2.29.4+ (2.31.0 installed: CVE-2022-24785, CVE-2022-31129) and jQuery UI 1.13.3
  (CVE-2021-41182/41183/41184, CVE-2022-31160). The vendored highlight.js
  (`app/scripts/utils/highlight.min.js`) is 10.7.3, from 9.15.6 (ReDoS, CVE-2020-26237
  prototype pollution); as it is ES2015, it has its own usemin block and is left out of
  the injector and ngAnnotate in `Gruntfile.js`. Code blocks in Markdown use the
  highlight.js 10.7 call form, and a fence with an unknown language falls back to
  auto-detection rather than throwing. A bower `overrides` entry gives jQuery UI's main file,
  so wiredep keeps it in `index.html` and `test/karma.conf.js`. lodash 4.17.15 is only a
  build-time dependency (npm, grunt) and is not loaded by the browser.

- **TH4-015** (high): `ActiveResponseSrv.run` appended the analyst's free-form `arguments` to
  the catalog's and sent them to the agent script; with `allowCustomCommand` any command name
  was sent, a path included; an account name could start with a dash (an option to
  `disable-account`) and a parameter that is neither an IP nor an account was not checked.
  `ActiveResponseInput` (in `WazuhConfig.scala`) now checks the command name, the parameter
  name, the value and each argument, and `ActiveResponseCommand.allowedArguments` lists what an
  analyst may add per command (none by default). The catalog's own arguments are checked when
  the configuration is read. The rules are in `wazuh/README.md` ("Active response catalog").

### Not changed

- TH4-013, left for a decision:
  - Bootstrap stays 3.4.1, the last 3.x release; CVE-2024-6484 (carousel XSS, a component
    the UI does not use) has no 3.x fix. Leaving it means moving the UI to Bootstrap 4 or 5.
  - Angular 1.8.3 is the last AngularJS release and gets no more fixes upstream.
- TH4-007, two parts left for a decision:
  - API keys and TOTP secrets are still stored as they are in the database. Hashing API
    keys ends `GET /api/v1/user/{id}/key` (show the key again) and needs a migration;
    encrypting TOTP secrets needs a key kept outside the database.
  - LDAP and AD `useSSL` still default to false: the default is in the ScalliGraph
    submodule, which points to the public TheHive-Project repository. Set `useSSL = true`
    in each LDAP or AD provider.

### How it was verified

- `LocalPasswordAuthSrvTest`: lockout after 5 wrong passwords by default, off with
  `maxAttempts = 0`, a locked account refused without a password check or a counted failure.
  `AuthenticationCtrlTest`: a locked account gets the wrong-password answer.
  `TOTPAuthSrvTest` (new): steps, distinct secrets, replay refused, 5 wrong codes then
  refusal until the window passes, failures forgotten after a right code.
  `LocalUserSrvSsoTest` (new): no organisation, no user; organisation only gives read-only;
  auto-creation off still refuses.
- `MispCtrlTest` (new): a read-only user gets 403 on cleaning MISP alerts, an analyst 204.
  `ConfigCtrlTest`: an organisation administrator stores a webhook with a bearer token and a
  proxy password; an analyst reads neither through `organisationGet` nor `organisationList`,
  the administrator reads both. `SecretRedactionTest` (new): masking at any depth.
- `frontend/test/security/markdown-sanitize.js` (new): 13 Markdown payloads (event
  handlers, `javascript:` with entities, `data:` URLs, svg, iframe, the known marked 0.3
  bypasses) through the real decorator in Chromium: no event handler or script URL in the
  output, no dialog, links carry `noopener noreferrer`, tables, bold and code still render.
  Without the `$sanitize` layer marked's own escaping also stopped these payloads; the new
  layer covers the bypasses reported for that option.
- `ActiveResponseInputTest` (new, 6 tests): arguments refused without `allowedArguments`,
  accepted when every one matches, refused past 16; a `.*` pattern still lets no `$()`,
  backquote, `;`, `|`, `&`, space, newline, quote or `>` through; custom commands with a path,
  `..`, a leading dot or dash refused; account names and other values starting with a dash or
  holding shell characters refused, `CORP\jdoe`, `WS01$` and `John Doe` accepted; bad catalog
  entries refused; the default catalog still reads, allows no arguments, and
  `allowCustomCommand` is off. Wazuh connector suite: 25 passed.
- TH4-013: `bower install` and `grunt build` succeed. The built UI (`dist/`), loaded in
  Chromium with a stub API, reaches the sign-in page with no script error or warning and
  reports Angular 1.8.3, jQuery 3.8.0, jQuery UI 1.13.3, underscore 1.13.8, moment 2.31.0
  and highlight.js. Through the app's own `marked` service, a `python` fence is highlighted
  and an unknown language falls back to auto-detection; `$sanitize` strips an `onerror` and
  a `javascript:` link. `markdown-sanitize.js` passes again on the new Angular sanitize.
  The repository has no karma specs to run.
- `client-common` `OutboundPolicyTest` (new, 10 tests, fake DNS): private networks allowed;
  link-local, metadata (IPv4, IPv6, IPv4-mapped, Alibaba), unspecified addresses refused by
  IP and by name; loopback refused unless allowed, also when one of several resolved
  addresses is loopback; only http and https; denied blocks, unknown hosts, allowedHosts;
  bad configuration refused; redirects and loose TLS dropped unless allowed; a refused URL
  (loopback, `file:`) builds a request without throwing, its `get` and `stream` fail with
  `OutboundDenied`, and nothing reaches a listener on the refused address.
- `StatusCtrlTest`: a caller who is not signed in gets only the sign-in settings and not the
  ZIP password; `/api/v1/status` gives the cluster state to admin@thehive.local only.
- Full suites, all passing: thehiveCore 229, Cortex connector 20, MISP connector 5,
  client-common 13, Wazuh connector 25 (with TH4-015). The Cortex and MISP tests run their clients
  through the new policy.

## TheHive 4 audit, Phase 1: critical fixes in the fork (2026-12-21, unreleased)

Branch `claude/th4-phase1-*`, off `claude/ecstatic-dirac-qhx4xs`. Fixes for the critical
findings of the TheHive 4 audit that are in TheHive's own code. The deployed stack in
AlRasedah/wazuh-thehive-soar runs the stock `thehiveproject/thehive4` image, so these reach a
deployment only once it builds TheHive from this fork; until then its Phase 0 proxy rules
(no `/fs`, no `PUT /api/config/{user,organisation}/notification`) block the same paths.

### Read this before upgrading

- **AppendToFile notifications are off.** To keep one, set
  `notification.appendToFile.enabled = true` and `notification.appendToFile.directory` in
  application.conf; the notifier then writes only to regular files directly in that
  directory (a name, or a full path inside it). Other paths are refused when the
  notification is loaded.
- **Users can no longer set their own notifications** (`PUT /api/config/user/notification`
  answers 403). A user notification already saved keeps working, except its AppendToFile
  and webhook notifiers, which are skipped. Organisation notifications, set by an
  organisation administrator, are unchanged.
- **Active responses have limits** (TH4-014): no response on every agent at once, at most
  5 agents per response, 10 responses per organisation per minute, and protected agents,
  addresses and accounts. Set `wazuh.activeResponse.guardrails` in application.conf to
  change them, and add your DNS servers, gateways, domain controllers, SOC network and
  Wazuh managers to `protectedCidrs`.
- **Attachments follow organisation visibility.** `/api/datastore/{id}` and
  `/api/datastorezip/{id}` answer 404 for an attachment that is not on an observable or task
  log of the caller's current organisation, or on the avatar of a user they can see. An
  attachment nothing links to is no longer downloadable.

### Fixed

- **TH4-001** (critical): any signed-in user could save notification settings that made
  TheHive append to any file it can write (AppendToFile) or post case data to a webhook.
  `ConfigCtrl.userSet` refuses the `notification` path; `NotificationActor` drops
  AppendToFile and webhook notifiers from user settings (`NotificationActor.userAllowed`);
  `AppendToFileProvider` is off by default, confined to one directory, refuses `..`,
  symbolic links and non-regular files, and opens the file with `NOFOLLOW_LINKS`. The
  webhook endpoint addresses themselves are checked with the ProxyWS fix (TH4-005, Phase 2).
- **TH4-002** (critical): `AttachmentOps.visible` was a TODO that returned every attachment,
  so any user of any organisation could download any attachment by its hash. It now goes
  through observables and logs of the current organisation (`organisationIds`) or a visible
  user's avatar; `AttachmentCtrl` passes the organisation service.
- **TH4-003** (critical): TheHiveFS (`/fs`, WebDAV) checked organisation visibility only on
  the case list. `VFS` now resolves every `/cases/{number}/...` path through
  `.visible(organisationSrv)`, a case number that is not a number resolves to nothing, and
  `Router.downloadFile` serves an attachment only through the case and kind in its path
  (it ignored the case before).
- **TH4-014** (critical): one active response could reach every agent of a Wazuh server
  (`allAgents`) or any number of them, and block any address, including the manager, the
  agent's own loopback or the cloud metadata address, with only the `manageAction`
  permission and no rate limit. The new `ActiveResponseGuard`, read from application.conf
  only (`wazuh.activeResponse.guardrails`, documented in `wazuh/README.md`), refuses
  `allAgents` unless allowed, more than `maxAgents` (5) agents, agent 000 and configured
  agents, protected address blocks (built-in loopback, link-local, multicast, broadcast,
  plus configured ones; IP literals only, so no DNS query), protected accounts, and more
  than `maxPerWindow` (10) responses per organisation per minute. A refused request is not
  sent and not counted.

### Not changed

- TH4-017/018 (vulnerable JARs) come with the rest of the report; they are not in this
  branch yet.
- The frontend's active response dialog is unchanged: a request the guardrails refuse
  shows the server's error message.

### How it was verified

- New and rewritten tests, all passing with `sbt "thehiveCore/testOnly ..."`:
  - `controllers/v0/AttachmentCtrlTest`: cert and soc download an attachment of their shared
    observable (body checked); pug gets 404 for both routes; an orphan attachment gets 404;
    `visible` per organisation.
  - `controllers/dav/VFSTest` (new): cert sees case #2, its listing and attachment; pug sees
    none of them and gets 403/404 on the download; `cases/two`, `cases/2x` resolve to
    nothing; an attachment is not served through another case.
  - `controllers/v0/ConfigCtrlTest`: `notification` (any case, leading space, sub-keys) is
    refused with 403 for a user; other user settings still save.
  - `services/notification/notifiers/AppendToFileTest` (new): off by default; needs a
    directory; `../`, absolute paths outside, sub-directories, empty and `.` refused;
    symbolic link and directory refused; user settings drop AppendToFile and webhook.
  - `wazuh/connector` `ActiveResponseGuardTest` (new, 11 tests): every agent refused by
    default; agent count; agent 000 and configured agents; built-in and configured address
    blocks (IPv4 and IPv6); host names and injected values refused; bad configuration
    refused at start; protected accounts; rate per organisation, refused requests not
    counted; built by Guice from application.conf. The connector's 18 tests pass.
- The whole `thehiveCore` suite: 227 tests, all passing after one stale expectation was
  fixed (`StatusCtrlTest` expected the free tag colour `#000000`; the branding commit
  cba5408 made it `#c37331`, so it failed before this branch too). The Cortex, MISP and
  Wazuh connector modules compile with their tests.

## Al-Rasedah SOAR: Wazuh connector and branding (2026-12-12, unreleased)

Changes on the branch `claude/ecstatic-dirac-qhx4xs` of AlRasedah/TheHive, on top of
TheHive 4.1.24. Not merged and not released. Development then moved to
AlRasedah/wazuh-thehive-soar, which runs TheHive 4.1.24-1 unchanged next to a separate
Wazuh SOAR service; this branch is kept as the first prototype. TheHive's AGPL-3.0
licence and attribution are unchanged.

### Added

- **Wazuh connector** (`wazuh/connector`, module `thehiveWazuh`, on by default; cba5408):
  - `POST /api/connector/wazuh/alert` turns a Wazuh alert into a TheHive alert: severity
    from the rule level, MITRE ATT&CK and agent tags, observables, deduplication, and an
    optional case at once from a configured rule level.
  - `POST /api/connector/wazuh/active-response` runs a command from a catalog on Wazuh
    agents (permission `manageAction`), records it as a `WazuhAction`, and logs it in the
    case task or alert it was started from.
  - Endpoints for agents, commands, status, history and context. Several Wazuh servers can
    be configured, each limited to its organisations.
  - Free tags default to the brand copper colour.
- **Frontend** (ba567b6): a Wazuh response page (servers, agents, response history); an
  active response dialog on alerts, cases and observables, with suggestions from the
  context, an agent picker, a platform check and a confirmation step; the Al-Rasedah logo,
  navy and copper theme, Inter and IBM Plex Sans Arabic fonts, login page, header, footer
  and favicons.
- **Wazuh side and docs** (8f114a1): `wazuh/integration/custom-alrasedah-soar.py`, the
  manager's integration script; `wazuh/mock/mock-wazuh-api.py`, a mock Wazuh API for
  testing; `wazuh/README.md`; a `wazuh` section in `conf/application.sample.conf`; the
  README rewritten for the Al-Rasedah SOAR.
- **Download and test** (63dfd9b): a GitHub Actions workflow
  (`.github/workflows/build-soar.yml`) that builds the server zip as a downloadable
  artifact; `wazuh/mock/test.conf`, `wazuh/mock/seed.sh` and four demo alerts to run the
  SOAR against the mock API, documented in the README.

### Changed

- The ScalliGraph submodule points to the public TheHive-Project repository; npm uses
  legacy peer resolution so the frontend installs on current npm; the Bintray resolver,
  shut down in 2021, is removed (63dfd9b).
- Python cache files are ignored, and two that were committed by mistake are removed
  (63dfd9b, fd9b31c).

### How it was verified

- Unit test of the alert mapping: `WazuhAlertMapperTest`, with a sample sshd brute-force
  alert.
- This entry was written afterwards, on request, from the commits; the build and test
  results of that time were not recorded.

## [4.1.24](https://github.com/TheHive-Project/TheHive/milestone/95) (2022-09-12)

**Fixed bugs:**

- [Bug] All analyzers become unavailable when an analyzer is updated [\#2420](https://github.com/TheHive-Project/TheHive/issues/2420)

## [4.1.23](https://github.com/TheHive-Project/TheHive/milestone/94) (2022-08-30)

**Fixed bugs:**

- [Bug] system user can be deleted by integrity checks [\#2406](https://github.com/TheHive-Project/TheHive/issues/2406)

## [4.1.22](https://github.com/TheHive-Project/TheHive/milestone/93) (2022-07-01)

**Implemented enhancements:**

- [Enhancement] Add check on user role [\#2401](https://github.com/TheHive-Project/TheHive/issues/2401)

**Fixed bugs:**

- [Bug] Use dedicated stream topic for stream dispatcher subscription [\#2400](https://github.com/TheHive-Project/TheHive/issues/2400)

## [4.1.21](https://github.com/TheHive-Project/TheHive/milestone/91) (2022-06-22)

**Fixed bugs:**

- [Bug] S3 storage fails with old version of Minio [\#2388](https://github.com/TheHive-Project/TheHive/issues/2388)
- [Bug ] Authentication Bypass Vulnerability [\#2391](https://github.com/TheHive-Project/TheHive/issues/2391)

## [4.1.20](https://github.com/TheHive-Project/TheHive/milestone/90) (2022-05-16)

**Implemented enhancements:**

- [Enhancement] Improve artifact creation from responder operation [\#2383](https://github.com/TheHive-Project/TheHive/issues/2383)
- [Enhancement] Accept operations in analyzer reports [\#2384](https://github.com/TheHive-Project/TheHive/issues/2384)
- [Enhancement] Add queries to filter observables based on the type of object it belongs to [\#2385](https://github.com/TheHive-Project/TheHive/issues/2385)

**Fixed bugs:**

- [Bug] Unable to use AWS S3 as storage backend  [\#2316](https://github.com/TheHive-Project/TheHive/issues/2316)
- [Bug] Typo on migration elasticsearch http config [\#2374](https://github.com/TheHive-Project/TheHive/issues/2374)

## [4.1.19](https://github.com/TheHive-Project/TheHive/milestone/89) (2022-04-07)

**Implemented enhancements:**

- Migrate hive3 to 4, migrate SSL error. Requesting SSL bypass option [\#2356](https://github.com/TheHive-Project/TheHive/issues/2356)
- [Enhancement] Improve logging [\#2371](https://github.com/TheHive-Project/TheHive/issues/2371)

**Fixed bugs:**

- [Bug] Regression starting with 4.1.17 in the migration tool with certificate validation  [\#2342](https://github.com/TheHive-Project/TheHive/issues/2342)
- [Bug] Deadlock when the index backend changed [\#2351](https://github.com/TheHive-Project/TheHive/issues/2351)
- [Bug][Security] TheHive4 libraries vulnerabilities [\#2362](https://github.com/TheHive-Project/TheHive/issues/2362)
- [Bug] The Link given in /etc/thehive/application.conf says error. [\#2364](https://github.com/TheHive-Project/TheHive/issues/2364)
- [Bug] An unshared case is still visible [\#2366](https://github.com/TheHive-Project/TheHive/issues/2366)
- [Bug] Prevent custom field creation if it already exists [\#2367](https://github.com/TheHive-Project/TheHive/issues/2367)
- [Bug] An user may exist without being member of any organisation [\#2368](https://github.com/TheHive-Project/TheHive/issues/2368)
- [Bug] Tags can't be updated [\#2369](https://github.com/TheHive-Project/TheHive/issues/2369)
- [Bug] Dashboarding on weeks provide incorrect results on specific dates [\#2370](https://github.com/TheHive-Project/TheHive/issues/2370)

## [4.1.18](https://github.com/TheHive-Project/TheHive/milestone/88) (2022-02-07)

**Implemented enhancements:**

- [Enhancement] Integrity check improvement [\#2334](https://github.com/TheHive-Project/TheHive/issues/2334)
- [Enhancement] Improve migration tool [\#2335](https://github.com/TheHive-Project/TheHive/issues/2335)

**Fixed bugs:**

- [Bug] "Character 8211 cannot match AsciiSet because it is out of range" error when downloading a report [\#1534](https://github.com/TheHive-Project/TheHive/issues/1534)
- [Bug] Can add a "space" as observable [\#2324](https://github.com/TheHive-Project/TheHive/issues/2324)
- [Bug]- Migration from Hive 3.4.4 to Hive 4.1.17 not working [\#2331](https://github.com/TheHive-Project/TheHive/issues/2331)
- [Bug] Duplicated entities after "db.janusgraph.forceDropAndRebuildIndex: true" with Elasticsearch index [\#2333](https://github.com/TheHive-Project/TheHive/issues/2333)
- [Bug] Query with parendId filter doesn't work (v0) [\#2336](https://github.com/TheHive-Project/TheHive/issues/2336)

## [4.1.17](https://github.com/TheHive-Project/TheHive/milestone/87) (2022-01-24)

**Implemented enhancements:**

- [Enhancement] Improve migration tool by accepting old versions of TheHive [\#2305](https://github.com/TheHive-Project/TheHive/issues/2305)
- Security concern [\#2309](https://github.com/TheHive-Project/TheHive/issues/2309)

**Fixed bugs:**

- [Bug] Action 'mergeCase' not mapped in v0  [\#2304](https://github.com/TheHive-Project/TheHive/issues/2304)
- Can't start after upgrade thehive4 (4.1.16-1) over (4.0.0-1) [Bug] [\#2308](https://github.com/TheHive-Project/TheHive/issues/2308)
- [Bug] Notifications are executed several times [\#2317](https://github.com/TheHive-Project/TheHive/issues/2317)

## [4.1.16](https://github.com/TheHive-Project/TheHive/milestone/86) (2021-12-17)

**Implemented enhancements:**

- [Feature Request] Remove persistent filters on "Similar Cases" tab [\#2282](https://github.com/TheHive-Project/TheHive/issues/2282)
- [Enhancement] When observable data is too big, use hash [\#2288](https://github.com/TheHive-Project/TheHive/issues/2288)
- Remove unnecessary log4j dependency  [\#2291](https://github.com/TheHive-Project/TheHive/issues/2291)

**Fixed bugs:**

- [Bug] Index fails with immense terms [\#2289](https://github.com/TheHive-Project/TheHive/issues/2289)
- [Bug] Marking an alert as read do not update it's "updatedAt" nor "updatedBy" field [\#2292](https://github.com/TheHive-Project/TheHive/issues/2292)

## [4.1.15](https://github.com/TheHive-Project/TheHive/milestone/85) (2021-12-06)

**Implemented enhancements:**

- [Feature Request] Add query to retrieve audit from an object [\#2266](https://github.com/TheHive-Project/TheHive/issues/2266)
- [Feature Request] Sort similar Alerts by Observables [\#2270](https://github.com/TheHive-Project/TheHive/issues/2270)
- [Enhancement] Add space after the title prefix from case template [\#2278](https://github.com/TheHive-Project/TheHive/issues/2278)

**Fixed bugs:**

- [Bug] Search without sort make queries slow [\#2261](https://github.com/TheHive-Project/TheHive/issues/2261)
- [Bug] Marking an alert as read do not update it's "updatedAt" field [\#2262](https://github.com/TheHive-Project/TheHive/issues/2262)
- [Bug] dataType removal doesn't work [\#2263](https://github.com/TheHive-Project/TheHive/issues/2263)
- [Bug] Fix index creation and rebuild [\#2265](https://github.com/TheHive-Project/TheHive/issues/2265)

## [4.1.14](https://github.com/TheHive-Project/TheHive/milestone/84) (2021-11-19)

**Implemented enhancements:**

- [FR] Add user/org in Analyzers requests parameters [\#2245](https://github.com/TheHive-Project/TheHive/issues/2245)
- [Feature Request] Add sort capability on "Profile" field of a organisations users list [\#2246](https://github.com/TheHive-Project/TheHive/issues/2246)
- [Feature Request] Add API for change observable from a type to another [\#2251](https://github.com/TheHive-Project/TheHive/issues/2251)

**Fixed bugs:**

- [Bug] Fix observable type inconsistencies [\#2248](https://github.com/TheHive-Project/TheHive/issues/2248)
- [Bug] Send notification to all viewing organisations [\#2249](https://github.com/TheHive-Project/TheHive/issues/2249)
- [Bug] Update the field caseId in alert when it is imported in case [\#2250](https://github.com/TheHive-Project/TheHive/issues/2250)
- [Bug] Incomplete alert observable details in search page [\#2252](https://github.com/TheHive-Project/TheHive/issues/2252)

## [4.1.13](https://github.com/TheHive-Project/TheHive/milestone/83) (2021-11-08)

**Implemented enhancements:**

- [Feature Request] Add API to link alert and case after a broken migration from TH3 [\#2238](https://github.com/TheHive-Project/TheHive/issues/2238)

**Fixed bugs:**

- [Bug] Migration breaks links between alerts and cases thus rendering all alert statuses as ignored [\#2232](https://github.com/TheHive-Project/TheHive/issues/2232)
- [Bug] Search Section results missing (Observables) [\#2233](https://github.com/TheHive-Project/TheHive/issues/2233)
- [Enhancement] Accept slash in attachment filename [\#2240](https://github.com/TheHive-Project/TheHive/issues/2240)

## [4.1.12](https://github.com/TheHive-Project/TheHive/milestone/82) (2021-10-29)

**Fixed bugs:**

- [Bug] Upon case merge: missing webhook events about the operation performed on merged cases [\#1969](https://github.com/TheHive-Project/TheHive/issues/1969)
- [Bug] Uploading zipped observables raises a ClassCastException [\#2224](https://github.com/TheHive-Project/TheHive/issues/2224)
- [Bug] The search for an observable data is slow [\#2225](https://github.com/TheHive-Project/TheHive/issues/2225)
- [Bug] Uploading files could cause TheHive crash with "too many open files" errror [\#2226](https://github.com/TheHive-Project/TheHive/issues/2226)
- [Bug] Configuration containing endpoint with "authentication: none" cannot be written [\#2231](https://github.com/TheHive-Project/TheHive/issues/2231)

## [4.1.11](https://github.com/TheHive-Project/TheHive/milestone/81) (2021-10-06)

**Implemented enhancements:**

- [Feature Request] Add the ability to update type of observable [\#2125](https://github.com/TheHive-Project/TheHive/issues/2125)

**Closed issues:**

- [Bug] Editing Someone Else's Dashboard [\#2212](https://github.com/TheHive-Project/TheHive/issues/2212)

**Fixed bugs:**

- [Bug] Dashboard are shared in read only by default [\#2190](https://github.com/TheHive-Project/TheHive/issues/2190)
- [Bug] Analyzer reports migration to 4.1.10 problem [\#2203](https://github.com/TheHive-Project/TheHive/issues/2203)

## [4.1.10](https://github.com/TheHive-Project/TheHive/milestone/79) (2021-08-26)

**Fixed bugs:**

- [Bug] Reload last case number from database periodically [\#2182](https://github.com/TheHive-Project/TheHive/issues/2182)

## [4.1.9](https://github.com/TheHive-Project/TheHive/milestone/78) (2021-07-23)

**Implemented enhancements:**

- [Enhancement] Add button for index rebuilding [\#2144](https://github.com/TheHive-Project/TheHive/issues/2144)

**Fixed bugs:**

- [Bug] MISP sync delete existing observables when updating existing Alert [\#2134](https://github.com/TheHive-Project/TheHive/issues/2134)
- [Bug] Livestream emptied of audit logs after TheHive reboot [\#2135](https://github.com/TheHive-Project/TheHive/issues/2135)
- [Bug] AddTagToCase operation does not work [\#2136](https://github.com/TheHive-Project/TheHive/issues/2136)

## [4.1.8](https://github.com/TheHive-Project/TheHive/milestone/77) (2021-07-19)

**Implemented enhancements:**

- [Feature Request] Improve SSO user auto creation [\#2127](https://github.com/TheHive-Project/TheHive/issues/2127)
- [Feature Request] Add simple improvements in alerts list [\#2129](https://github.com/TheHive-Project/TheHive/issues/2129)

**Closed issues:**

- typo in entrypoint man for "cortex-hostnames" [\#2114](https://github.com/TheHive-Project/TheHive/issues/2114)

**Fixed bugs:**

- [Bug] TheHive updates an alert from an updated MISP event but not the promoted Case [\#2110](https://github.com/TheHive-Project/TheHive/issues/2110)

## [4.1.7](https://github.com/TheHive-Project/TheHive/milestone/76) (2021-07-05)

**Implemented enhancements:**

- [Enhancement] Copy the database even if the schema version doesn't match (with force flag) [\#2105](https://github.com/TheHive-Project/TheHive/issues/2105)

**Fixed bugs:**

- [Bug] Issue with Migration 3.5.1 -> 4.1.6 [\#2089](https://github.com/TheHive-Project/TheHive/issues/2089)
- [Bug] Fix serialization for case number messages [\#2107](https://github.com/TheHive-Project/TheHive/issues/2107)
- [Bug] Case is removed if the assignee is removed [\#2109](https://github.com/TheHive-Project/TheHive/issues/2109)

## [4.1.6](https://github.com/TheHive-Project/TheHive/milestone/75) (2021-06-14)

**Implemented enhancements:**

- [Feature Request] Add API to repair database [\#2081](https://github.com/TheHive-Project/TheHive/issues/2081)

**Fixed bugs:**

- [Bug] Editing case template tasks incorrectly removes tasks  [\#1926](https://github.com/TheHive-Project/TheHive/issues/1926)
- [Bug] When creating cases from alerts via API, the same case number gets assigned to multiple distinct cases [\#1970](https://github.com/TheHive-Project/TheHive/issues/1970)
- [Bug] src:MISP-ORG missing on MISP alerts [\#2058](https://github.com/TheHive-Project/TheHive/issues/2058)
- [Bug] Analyzer reports dissapear in 4.1.5 (observable already exists error) [\#2059](https://github.com/TheHive-Project/TheHive/issues/2059)
- [Bug] CaseNumber Conflict [\#2061](https://github.com/TheHive-Project/TheHive/issues/2061)
- [Bug] Alert tags glitch after previewing alert [\#2062](https://github.com/TheHive-Project/TheHive/issues/2062)
- [Bug] Case Template content mixed across organisations [\#2068](https://github.com/TheHive-Project/TheHive/issues/2068)
- [Bug] /api/v1/<user.ID>/key returns 401/403 if user hasn't key [\#2069](https://github.com/TheHive-Project/TheHive/issues/2069)
- [Bug] When API call returns failure, actual response depends on  authentication methods [\#2070](https://github.com/TheHive-Project/TheHive/issues/2070)
- [Bug] Deleting observables doesn't produce audit log [\#2076](https://github.com/TheHive-Project/TheHive/issues/2076)

## [4.1.5](https://github.com/TheHive-Project/TheHive/milestone/74) (2021-06-03)

**Implemented enhancements:**

- [Enhancement] Improve API v1 [\#2010](https://github.com/TheHive-Project/TheHive/issues/2010)
- [Enhancement] Improve integrity checks [\#2033](https://github.com/TheHive-Project/TheHive/issues/2033)
- [Feature Request] Add the ability to copy data from a database to another [\#2042](https://github.com/TheHive-Project/TheHive/issues/2042)
- [Feature Request] Add organisation name in responder data [\#2048](https://github.com/TheHive-Project/TheHive/issues/2048)
- [Feature Request] Add alert updatable fields [\#2055](https://github.com/TheHive-Project/TheHive/issues/2055)

**Closed issues:**

- [Bug] API GET /api/alert fails when similarity is specified [\#1981](https://github.com/TheHive-Project/TheHive/issues/1981)

**Fixed bugs:**

- [Bug] Imported filter does not show alerts which are associated to removed cases [\#1940](https://github.com/TheHive-Project/TheHive/issues/1940)
- [Bug]  Observable already exists [\#1963](https://github.com/TheHive-Project/TheHive/issues/1963)
- [Bug] using quick-filter "shared with my org" takes arround 90 seconds [\#1979](https://github.com/TheHive-Project/TheHive/issues/1979)
- [Bug] Analyzer reports dissapear in 4.1.4 (observable already exists error) [\#1982](https://github.com/TheHive-Project/TheHive/issues/1982)
- [Bug] Merge Into Case search by title not working [\#1983](https://github.com/TheHive-Project/TheHive/issues/1983)
- [Bug] Able to merge alert into closed case, even though it is not allowed [\#1985](https://github.com/TheHive-Project/TheHive/issues/1985)
- Custom Dashboards issue - see #1877 as reference [Bug] [\#2001](https://github.com/TheHive-Project/TheHive/issues/2001)
- [Question] A security issue? [\#2008](https://github.com/TheHive-Project/TheHive/issues/2008)
- [Bug] Case description edit button misplaced after description update [\#2012](https://github.com/TheHive-Project/TheHive/issues/2012)
- [Bug] Analyzer list is not refreshing properly when organization change [\#2025](https://github.com/TheHive-Project/TheHive/issues/2025)
- [Bug] Alert list constantly resets [\#2030](https://github.com/TheHive-Project/TheHive/issues/2030)
- [Bug] Can't Delete Case Custom Field (contains [ character) After Migration [\#2043](https://github.com/TheHive-Project/TheHive/issues/2043)
- [Bug] Unable to find case by Case Number [\#2044](https://github.com/TheHive-Project/TheHive/issues/2044)
- [Bug] add TTP error message on the hive - 4.1.4-1 [\#2045](https://github.com/TheHive-Project/TheHive/issues/2045)
- [Bug] Merge Into Case search by title not a real search [\#2049](https://github.com/TheHive-Project/TheHive/issues/2049)
- [Bug] max-attributes param not working for MISP [\#2050](https://github.com/TheHive-Project/TheHive/issues/2050)
- [Bug] Invalid output when a file observable already exist [\#2054](https://github.com/TheHive-Project/TheHive/issues/2054)

## [4.1.4](https://github.com/TheHive-Project/TheHive/milestone/73) (2021-04-15)

**Implemented enhancements:**

- [Feature Request] Sort case templates in alert Import drop down menu [\#1956](https://github.com/TheHive-Project/TheHive/issues/1956)
- [Enhancement] Make alert deletion more robust [\#1967](https://github.com/TheHive-Project/TheHive/issues/1967)

**Fixed bugs:**

- [Bug] Alert counter refresh not working [\#1911](https://github.com/TheHive-Project/TheHive/issues/1911)
- [Bug] Enabled or Disabled Taxonomies doesn't work [\#1957](https://github.com/TheHive-Project/TheHive/issues/1957)
- [Bug] TheHive 4.1.3-1 Task in Case is not visible [\#1964](https://github.com/TheHive-Project/TheHive/issues/1964)
- [Bug] Aggregation on custom fields provides incorect result (again) [\#1965](https://github.com/TheHive-Project/TheHive/issues/1965)
- [Bug] TheHive startup times out if schema evolution is long [\#1966](https://github.com/TheHive-Project/TheHive/issues/1966)
- [Bug] Default analyst rol cant add TTPs [\#1968](https://github.com/TheHive-Project/TheHive/issues/1968)
- [Bug] Links section should not be empty in Observables details view [\#1972](https://github.com/TheHive-Project/TheHive/issues/1972)
- [Bug] Deleting a shared rule case for org2 - deleting observables (sharing to org2) from the org1. [\#1973](https://github.com/TheHive-Project/TheHive/issues/1973)
- [Bug] AddTagToArtifact operation not working in 4.1.3 [\#1974](https://github.com/TheHive-Project/TheHive/issues/1974)

## [4.1.3](https://github.com/TheHive-Project/TheHive/milestone/72) (2021-04-12)

**Implemented enhancements:**

- [Improvement] Cleanup deprecated filter usage [\#1922](https://github.com/TheHive-Project/TheHive/issues/1922)
- [Improvement] Make the property "Imported" in alerts optimised for index [\#1923](https://github.com/TheHive-Project/TheHive/issues/1923)
- [Feature Request] Display case templates in alphabetic order in "New case" menu [\#1925](https://github.com/TheHive-Project/TheHive/issues/1925)
- [Enhancement] Prevent the application to start if database initialisation fails [\#1935](https://github.com/TheHive-Project/TheHive/issues/1935)
- [Enhancement] Improve performance [\#1946](https://github.com/TheHive-Project/TheHive/issues/1946)
- [Enhancement] Remove blocking queries in some UI pages [\#1948](https://github.com/TheHive-Project/TheHive/issues/1948)
- [Enhancement] Use polluingDuration config from the UI [\#1951](https://github.com/TheHive-Project/TheHive/issues/1951)
- [Enhancement] Disable confirm buttons in import dialogs [\#1953](https://github.com/TheHive-Project/TheHive/issues/1953)
- [Enhancement] Add environment file in service [\#1954](https://github.com/TheHive-Project/TheHive/issues/1954)

**Fixed bugs:**

- [Bug] Add "Not assigned" to Assignee field on task page for tasks without an assigned user [\#1508](https://github.com/TheHive-Project/TheHive/issues/1508)
- [Bug] (Still) slow loading of list-tags endpoint with 4.1.2 [\#1914](https://github.com/TheHive-Project/TheHive/issues/1914)
- [Bug] Aggregation on custom fields provides incorect result [\#1921](https://github.com/TheHive-Project/TheHive/issues/1921)
- [Bug] Very slow load of Case Task list in UI in 4.1.2 [\#1927](https://github.com/TheHive-Project/TheHive/issues/1927)
- [Bug] Task "Take" Button not working [\#1931](https://github.com/TheHive-Project/TheHive/issues/1931)
- [Bug] Cluster: new nodes fail to start when the oldest node has been restarted [\#1934](https://github.com/TheHive-Project/TheHive/issues/1934)
- [Bug] Index status page is very slow [\#1936](https://github.com/TheHive-Project/TheHive/issues/1936)
- [Bug] Update of color in tags [\#1950](https://github.com/TheHive-Project/TheHive/issues/1950)

## [4.1.2](https://github.com/TheHive-Project/TheHive/milestone/71) (2021-03-29)

**Implemented enhancements:**

- [Feature Request] Add case search by TTP [\#1893](https://github.com/TheHive-Project/TheHive/issues/1893)

**Fixed bugs:**

- [Bug] Slow loading of TheHive because of Tags [\#1869](https://github.com/TheHive-Project/TheHive/issues/1869)
- [Bug] After migration from 4.0.5 to 4.1.0 old tasklogs are not returned by "/api/v1/query?name=case-task-logs" query [\#1875](https://github.com/TheHive-Project/TheHive/issues/1875)
- Dashboards - custom fields  [\#1877](https://github.com/TheHive-Project/TheHive/issues/1877)
- [Bug] TH 4.1.1 : Filter by "IMPORTED" does not work for alerts imported into existing cases [\#1891](https://github.com/TheHive-Project/TheHive/issues/1891)
- [Bug] Fix the S3 configuration options [\#1892](https://github.com/TheHive-Project/TheHive/issues/1892)
- [Bug] All attachments in task logs disappeared following upgrade to 4.1.1 [\#1894](https://github.com/TheHive-Project/TheHive/issues/1894)
- [Bug] Continued performance issues after upgrade to 4.1.1 [\#1896](https://github.com/TheHive-Project/TheHive/issues/1896)
- [Bug] Fix issues dashboard list [\#1901](https://github.com/TheHive-Project/TheHive/issues/1901)
- [Bug] Migration tool migrates unsupported elastic index [\#1907](https://github.com/TheHive-Project/TheHive/issues/1907)
- [Bug] Folder permissions are not correctly set in docker image [\#1908](https://github.com/TheHive-Project/TheHive/issues/1908)

## [4.1.1](https://github.com/TheHive-Project/TheHive/milestone/70) (2021-03-23)

**Implemented enhancements:**

- [Feature Request] Include organisation ID in webhooks [\#1865](https://github.com/TheHive-Project/TheHive/issues/1865)

**Closed issues:**

- [Bug] Importing the ATT&CK library fails on 4.1 [\#1862](https://github.com/TheHive-Project/TheHive/issues/1862)
- Thehive4.1.0 Issues with Lucene [\#1863](https://github.com/TheHive-Project/TheHive/issues/1863)

**Fixed bugs:**

- [Bug] TheHive doesn't start if webhook is configured without authentication [\#1859](https://github.com/TheHive-Project/TheHive/issues/1859)
- [Bug] Migration fails from 4.0.5 to 4.1 [\#1861](https://github.com/TheHive-Project/TheHive/issues/1861)
- [Bug] Filter by "IMPORTED" does not work [\#1866](https://github.com/TheHive-Project/TheHive/issues/1866)
- [Bug] TheHive doesn't start in cluster mode (serializer is missing) [\#1868](https://github.com/TheHive-Project/TheHive/issues/1868)
- [Bug] Full-text search is slow [\#1870](https://github.com/TheHive-Project/TheHive/issues/1870)

## [4.1.0](https://github.com/TheHive-Project/TheHive/milestone/56) (2021-03-18)

**Implemented enhancements:**

- Suggestion: Marge cases on the oldest and close the newest as duplicated [\#960](https://github.com/TheHive-Project/TheHive/issues/960)
- [Feature Request] Implement case merging feature [\#1264](https://github.com/TheHive-Project/TheHive/issues/1264)
- [Enhancement] Enrich v1 API [\#1454](https://github.com/TheHive-Project/TheHive/issues/1454)
- [Feature Request] Prompt to save changes to Case Templates before navigating away [\#1524](https://github.com/TheHive-Project/TheHive/issues/1524)
- [Feature Request] allow user to choose the format of the date displayed [\#1583](https://github.com/TheHive-Project/TheHive/issues/1583)
- [Feature Request] Add support to taxonomies [\#1670](https://github.com/TheHive-Project/TheHive/issues/1670)
- [Enhancement] Improve search performance by using external index engine [\#1731](https://github.com/TheHive-Project/TheHive/issues/1731)
- [Feature Request] Default filter of alert case similarity : add "No filter" as an option [\#1750](https://github.com/TheHive-Project/TheHive/issues/1750)
- [Feature Request] Add MITRE ATT&CK support [\#1766](https://github.com/TheHive-Project/TheHive/issues/1766)
- [Feature Request] Show case status in the default view (open / closed as FP / closed as TP, etc.)  [\#1781](https://github.com/TheHive-Project/TheHive/issues/1781)
- [Enhancement] Create logfile after installation [\#1789](https://github.com/TheHive-Project/TheHive/issues/1789)
- [Feature Request] Revamp case template admin section [\#1804](https://github.com/TheHive-Project/TheHive/issues/1804)
- [Feature Request] Improve date fields in data lists [\#1807](https://github.com/TheHive-Project/TheHive/issues/1807)
- [Feature Request] Enhance organisation list page [\#1813](https://github.com/TheHive-Project/TheHive/issues/1813)
- [Feature Request] Add a platform status page [\#1815](https://github.com/TheHive-Project/TheHive/issues/1815)
- [Feature Request] Add organisation free tags administration section [\#1816](https://github.com/TheHive-Project/TheHive/issues/1816)
- [Feature Request] Enhance the dashboard list section [\#1817](https://github.com/TheHive-Project/TheHive/issues/1817)
- [Enhancement] Add migration from TheHive 3.5.1 [\#1818](https://github.com/TheHive-Project/TheHive/issues/1818)
- [Feature Request] Additional case bulk actions [\#1821](https://github.com/TheHive-Project/TheHive/issues/1821)
- [Feature Request] Add support to "isEmpty" filter option [\#1824](https://github.com/TheHive-Project/TheHive/issues/1824)
- [Feature Request] Improve task list page [\#1831](https://github.com/TheHive-Project/TheHive/issues/1831)
- [Feature Request] Disk usage monitoring API route [\#1843](https://github.com/TheHive-Project/TheHive/issues/1843)
- [Feature Request] Allow cancelling task action request [\#1844](https://github.com/TheHive-Project/TheHive/issues/1844)
- [Feature Request] Add more quick filters to case list [\#1848](https://github.com/TheHive-Project/TheHive/issues/1848)
- [Feature Request] Add support of authentication in webhooks [\#1850](https://github.com/TheHive-Project/TheHive/issues/1850)
- [Feature Request] Allow removing a custom field from a case [\#1852](https://github.com/TheHive-Project/TheHive/issues/1852)

**Closed issues:**

- [Feature Request] Alphabetize Case Template view [\#1551](https://github.com/TheHive-Project/TheHive/issues/1551)
- [Feature Request] Add the ability to directly close a task [\#1727](https://github.com/TheHive-Project/TheHive/issues/1727)
- [Question] Tags and custom fields can be seen across organisations / potential for data leakage  [\#1778](https://github.com/TheHive-Project/TheHive/issues/1778)
- [Feature Request] Allow user to reorder case templates, or display them in alphabetic order [\#1787](https://github.com/TheHive-Project/TheHive/issues/1787)
- [Repository] Improve github issue templates [\#1840](https://github.com/TheHive-Project/TheHive/issues/1840)

**Fixed bugs:**

- Can not view or delete alert when delete the case that created by Import Alert [\#1123](https://github.com/TheHive-Project/TheHive/issues/1123)
- Imported Alerts Cannot be Deleted [\#1201](https://github.com/TheHive-Project/TheHive/issues/1201)
- [Bug] Creating Cases via API ignores the owner field [\#1473](https://github.com/TheHive-Project/TheHive/issues/1473)
- [Bug] Missing cases migrating from TH3 to TH4 [\#1682](https://github.com/TheHive-Project/TheHive/issues/1682)
- [Bug] Attachment files are not deleted from local filesystem storage when logs is deleted [\#1687](https://github.com/TheHive-Project/TheHive/issues/1687)
- [Bug] Impossible to switch organization if organization name contains an accent [\#1741](https://github.com/TheHive-Project/TheHive/issues/1741)
- [Bug] Filtering issue [\#1753](https://github.com/TheHive-Project/TheHive/issues/1753)
- Identical URL Observables can still be added multiple times to the same case [\#1756](https://github.com/TheHive-Project/TheHive/issues/1756)
- [Bug] Integrity checks for user deduplication is not run when an user is added [\#1759](https://github.com/TheHive-Project/TheHive/issues/1759)
- [Bug] Deleting a shared case on org2 doesn't delete task from the Org1 resulting in log spam and undeletable task [\#1767](https://github.com/TheHive-Project/TheHive/issues/1767)
- [Bug] Fix pivoting from donuts to search pages on custom fields based widgets [\#1777](https://github.com/TheHive-Project/TheHive/issues/1777)
- [Bug] Unable to migrate to TH 4.0.5 [\#1785](https://github.com/TheHive-Project/TheHive/issues/1785)
- [Bug] Elapsed time for re-opened cases is showed as "closed". [\#1796](https://github.com/TheHive-Project/TheHive/issues/1796)
- [Bug] Observables list doesn't reload  [\#1802](https://github.com/TheHive-Project/TheHive/issues/1802)
- [Bug] Error in handling users included in many organisations [\#1803](https://github.com/TheHive-Project/TheHive/issues/1803)
- [Bug] Organisation users list doesn't include update date [\#1805](https://github.com/TheHive-Project/TheHive/issues/1805)
- [Bug] Reveal API key not working for users with profile analyst [\#1806](https://github.com/TheHive-Project/TheHive/issues/1806)
- [Bug] Observables not present in some events imported from MISP [\#1819](https://github.com/TheHive-Project/TheHive/issues/1819)
- [Bug] Migration: parameter input is unusable [\#1827](https://github.com/TheHive-Project/TheHive/issues/1827)
- [Bug] Migration of caseTemplate without task fails [\#1828](https://github.com/TheHive-Project/TheHive/issues/1828)
- [Bug] - Use API v1 to fetch observable job history [\#1838](https://github.com/TheHive-Project/TheHive/issues/1838)
- [Bug] File observables with special character in name can not be downloaded [\#1842](https://github.com/TheHive-Project/TheHive/issues/1842)
- [Bug] Shared dashboards are not editable [\#1849](https://github.com/TheHive-Project/TheHive/issues/1849)
- [Bug] Disable the Audit search section [\#1851](https://github.com/TheHive-Project/TheHive/issues/1851)

## [4.0.5](https://github.com/TheHive-Project/TheHive/milestone/68) (2021-02-08)

**Implemented enhancements:**

- Support for using asterisks by tag-filtering [\#933](https://github.com/TheHive-Project/TheHive/issues/933)
- "Close tasks and case" deletes tasks instead of closing them [\#1755](https://github.com/TheHive-Project/TheHive/issues/1755)
- [Enhancement] Add schema update status in status API [\#1782](https://github.com/TheHive-Project/TheHive/issues/1782)

**Closed issues:**

- Running TheHive 4.0.1-1 it appears that application.log is no longer rotated. [\#1746](https://github.com/TheHive-Project/TheHive/issues/1746)

**Fixed bugs:**

- [Bug] RPM package does not create secret.conf file [\#1248](https://github.com/TheHive-Project/TheHive/issues/1248)
- [Bug] More webhooks or more detailed webhook events [\#1739](https://github.com/TheHive-Project/TheHive/issues/1739)
- [Bug] Webhooks opening infinite amount of files [\#1743](https://github.com/TheHive-Project/TheHive/issues/1743)
- [Bug] Dashboards are always created as private [\#1754](https://github.com/TheHive-Project/TheHive/issues/1754)
- [Bug]/Unable to get MISP organisation [\#1758](https://github.com/TheHive-Project/TheHive/issues/1758)
- [Bug] TheHive 4 Cluster and Haproxy with roundrobin [\#1760](https://github.com/TheHive-Project/TheHive/issues/1760)
- [Bug] TheHive -> MISP works. MISP -> TheHive not. [\#1761](https://github.com/TheHive-Project/TheHive/issues/1761)
- [Bug] TheHive 4.0.4 cannot show tasks created in previous versions [\#1763](https://github.com/TheHive-Project/TheHive/issues/1763)
- [Bug] `Imported` property in Alerts not taken into account  [\#1769](https://github.com/TheHive-Project/TheHive/issues/1769)
- [Bug] Sort field list in dashboard widget filters [\#1771](https://github.com/TheHive-Project/TheHive/issues/1771)
- [Bug] Dashboard on organisation (and other) doesn't work [\#1772](https://github.com/TheHive-Project/TheHive/issues/1772)
- [BUG] Cannot link multiple organisations together [\#1773](https://github.com/TheHive-Project/TheHive/issues/1773)
- [Bug] Fix custom field filters in v0 APIs [\#1779](https://github.com/TheHive-Project/TheHive/issues/1779)

## [4.0.4](https://github.com/TheHive-Project/TheHive/milestone/67) (2021-01-12)

**Implemented enhancements:**

- [Feature Request] Add alert observable API endpoints [\#1732](https://github.com/TheHive-Project/TheHive/issues/1732)
- [Feature Request] Add alert import date property [\#1733](https://github.com/TheHive-Project/TheHive/issues/1733)
- [Feature Request] Add handling duration properties to imported Alert type [\#1734](https://github.com/TheHive-Project/TheHive/issues/1734)

**Fixed bugs:**

- [Bug] TheHive doesn't start if cassandra is not ready [\#1725](https://github.com/TheHive-Project/TheHive/issues/1725)
- [Bug] Alert imported multiple times (bis) [\#1738](https://github.com/TheHive-Project/TheHive/issues/1738)
- [Bug] Cosmetic fix in alert observables list [\#1744](https://github.com/TheHive-Project/TheHive/issues/1744)

## [4.0.3](https://github.com/TheHive-Project/TheHive/milestone/66) (2020-12-22)

**Implemented enhancements:**

- Providing output details for Responders [\#1293](https://github.com/TheHive-Project/TheHive/issues/1293)
- [Enhancement] Change artifacts by observables on the onMouseOver tooltip of the eye icon of observable [\#1695](https://github.com/TheHive-Project/TheHive/issues/1695)
- [Enhancement] Enhance support of S3 for attachment storage [\#1705](https://github.com/TheHive-Project/TheHive/issues/1705)
- [Enhancement] Update the headers of basic info sections [\#1710](https://github.com/TheHive-Project/TheHive/issues/1710)
- [Enhancement] Add poll duration config for UI Stream [\#1720](https://github.com/TheHive-Project/TheHive/issues/1720)

**Fixed bugs:**

- [Bug] MISP filters are not correctly implemented [\#1685](https://github.com/TheHive-Project/TheHive/issues/1685)
- [Bug] The query "getObservable" doesn't work for alert observables [\#1691](https://github.com/TheHive-Project/TheHive/issues/1691)
- [Bug] Click analyzers mini-report does not load the full report [\#1694](https://github.com/TheHive-Project/TheHive/issues/1694)
- [Bug] Import file observable in gui generate error [\#1697](https://github.com/TheHive-Project/TheHive/issues/1697)
- [Bug] Cannot search for alerts per observables [\#1707](https://github.com/TheHive-Project/TheHive/issues/1707)
- [Bug] Serialization problem in cluster mode [\#1708](https://github.com/TheHive-Project/TheHive/issues/1708)
- [Bug] Issue with sorting [\#1716](https://github.com/TheHive-Project/TheHive/issues/1716)
- [Bug] Identical URL Observables can be added multiple times to the same case [\#1718](https://github.com/TheHive-Project/TheHive/issues/1718)

## [4.0.2](https://github.com/TheHive-Project/TheHive/milestone/64) (2020-11-20)

**Implemented enhancements:**

- [Feature Request] Add a dedicated permission to give access to TheHiveFS [\#1655](https://github.com/TheHive-Project/TheHive/issues/1655)
- [Feature Request] Normalize editable input fields [\#1669](https://github.com/TheHive-Project/TheHive/issues/1669)

**Fixed bugs:**

- [Bug] Unable to list Cases [\#1598](https://github.com/TheHive-Project/TheHive/issues/1598)
- [Bug] Alert to case merge is broken in v4.0.1 [\#1648](https://github.com/TheHive-Project/TheHive/issues/1648)
- [Bug] Attachment.* filters are broken under observable search in v4.0.1  [\#1649](https://github.com/TheHive-Project/TheHive/issues/1649)
- [Bug] Result of observable update API v0 is empty [\#1652](https://github.com/TheHive-Project/TheHive/issues/1652)
- [Bug] Display issue of custom fields [\#1653](https://github.com/TheHive-Project/TheHive/issues/1653)
- [Bug] Persistent AuditSrv:undefined error on 4.0.1 [\#1656](https://github.com/TheHive-Project/TheHive/issues/1656)
- [Bug] Issues with case attachments section [\#1657](https://github.com/TheHive-Project/TheHive/issues/1657)
- [Bug] API method broken: /api/case/artifact/_search in 4.0.1 [\#1659](https://github.com/TheHive-Project/TheHive/issues/1659)
- [Bug] API method broken: /api/case/task/log/_search in 4.0.1 [\#1660](https://github.com/TheHive-Project/TheHive/issues/1660)
- [Bug] Unable to define ES index on migration [\#1661](https://github.com/TheHive-Project/TheHive/issues/1661)
- [Bug] Dashboard max aggregation on custom-integer field does not work [\#1662](https://github.com/TheHive-Project/TheHive/issues/1662)
- [Bug] Missing the fix for errorMessage [\#1666](https://github.com/TheHive-Project/TheHive/issues/1666)
- [Bug] Fix alert details dialog [\#1672](https://github.com/TheHive-Project/TheHive/issues/1672)
- [Bug] error 500 with adding an empty file in Observables of an Alert [\#1673](https://github.com/TheHive-Project/TheHive/issues/1673)
- [Bug] Fix migration of audit logs [\#1676](https://github.com/TheHive-Project/TheHive/issues/1676)

## [4.0.1](https://github.com/TheHive-Project/TheHive/milestone/60) (2020-11-13)

**Implemented enhancements:**

- [Enhancement] Remove gremlin-scala library  [\#1501](https://github.com/TheHive-Project/TheHive/issues/1501)
- [Feature request] Improve case similarity details in alert preview pane [\#1579](https://github.com/TheHive-Project/TheHive/issues/1579)
- [Enhancement] Check tag autocompletion [\#1611](https://github.com/TheHive-Project/TheHive/issues/1611)
- [Feature] Add Cortex related notifiers in notification system [\#1619](https://github.com/TheHive-Project/TheHive/issues/1619)
- [Feature] Add properties related to share [\#1621](https://github.com/TheHive-Project/TheHive/issues/1621)
- [Feature Request] Update user settings view to give access to API key  [\#1623](https://github.com/TheHive-Project/TheHive/issues/1623)
- [Feature Request] Permit to disable similarity (case and alert) for some observable [\#1625](https://github.com/TheHive-Project/TheHive/issues/1625)
- [Enhancement] Add link to report template archive [\#1627](https://github.com/TheHive-Project/TheHive/issues/1627)
- [Enahancement] Display TheHive version in the login page [\#1629](https://github.com/TheHive-Project/TheHive/issues/1629)
- [Feature Request] Display custom fields in alert and case list [\#1637](https://github.com/TheHive-Project/TheHive/issues/1637)
- [Feature Request] Revamp the statistics section in lists [\#1641](https://github.com/TheHive-Project/TheHive/issues/1641)
- [Enhancement] Improve the filter observables panel [\#1642](https://github.com/TheHive-Project/TheHive/issues/1642)
- [Enhancement] Refine the migration of users with admin role [\#1645](https://github.com/TheHive-Project/TheHive/issues/1645)

**Closed issues:**

- [Bug] default MISP connector import line has a typo [\#1595](https://github.com/TheHive-Project/TheHive/issues/1595)

**Fixed bugs:**

- [Bug] MISP->THEHIVE4 'ExportOnly' and 'Exceptions' ignored in application.conf file [\#1482](https://github.com/TheHive-Project/TheHive/issues/1482)
- [Bug] Mobile-responsive Hamburger not visible [\#1290](https://github.com/TheHive-Project/TheHive/issues/1290)
- [Bug] Unable to start TheHive after migration [\#1450](https://github.com/TheHive-Project/TheHive/issues/1450)
- [Bug] Expired session should show a dialog or login page on pageload [\#1456](https://github.com/TheHive-Project/TheHive/issues/1456)
- [Bug] TheHive 4 - Application.conf file  [\#1461](https://github.com/TheHive-Project/TheHive/issues/1461)
- [Bug] Improve migration [\#1469](https://github.com/TheHive-Project/TheHive/issues/1469)
- [Bug] Merge Alert in similar Case button does not work [\#1470](https://github.com/TheHive-Project/TheHive/issues/1470)
- [Bug] Missing Case number in Alert Preview / Similar Cases tab [\#1471](https://github.com/TheHive-Project/TheHive/issues/1471)
- [Bug] Dashboard shared/private [\#1474](https://github.com/TheHive-Project/TheHive/issues/1474)
- [Bug]Migration tool date/number/duration params don't work [\#1478](https://github.com/TheHive-Project/TheHive/issues/1478)
- [Bug] AuditSrv: undefined on non-case page(s), thehive4-4.0.0-1, Ubuntu [\#1479](https://github.com/TheHive-Project/TheHive/issues/1479)
- [Bug] Unable to enumerate tasks via API [\#1483](https://github.com/TheHive-Project/TheHive/issues/1483)
- [Bug] Case close notification displays "#undefined" instead of case number [\#1488](https://github.com/TheHive-Project/TheHive/issues/1488)
- [Bug] Task under "Waiting tasks" and "My tasks" do not display the case number [\#1489](https://github.com/TheHive-Project/TheHive/issues/1489)
- [Bug] Live Stream log in main page is not limited to 10 entries [\#1490](https://github.com/TheHive-Project/TheHive/issues/1490)
- [Bug] Several API Endpoints could never get called due to the routing structure [\#1492](https://github.com/TheHive-Project/TheHive/issues/1492)
- [Bug] Missing link to linked cases from observable details view [\#1494](https://github.com/TheHive-Project/TheHive/issues/1494)
- [Bug] TheHive V4 API Errors "Operation Not Permitted" and "Date format" [\#1496](https://github.com/TheHive-Project/TheHive/issues/1496)
- [Bug] V4 Merge observable tags with existing observables during importing alerts into case [\#1499](https://github.com/TheHive-Project/TheHive/issues/1499)
- [Bug] Multiline dashboard doesn't work [\#1503](https://github.com/TheHive-Project/TheHive/issues/1503)
- [Bug] Tags of observables in Alerts are not created when promoted [\#1510](https://github.com/TheHive-Project/TheHive/issues/1510)
- [Bug] Alert creation fails if alert contains similar observables [\#1514](https://github.com/TheHive-Project/TheHive/issues/1514)
- [Bug] "Undefined" in notification message when a case is closed [\#1515](https://github.com/TheHive-Project/TheHive/issues/1515)
- [Bug] The creation of multiline observable is not possible [\#1517](https://github.com/TheHive-Project/TheHive/issues/1517)
- [Bug] Entrypoint: Waiting for cassandra with --no-config [\#1519](https://github.com/TheHive-Project/TheHive/issues/1519)
- [Bug] Suppress Reduntant AuthenticationFailed Error+Warn [\#1523](https://github.com/TheHive-Project/TheHive/issues/1523)
- [Bug] API v0: "startDate" sort criteria not implemented [\#1540](https://github.com/TheHive-Project/TheHive/issues/1540)
- [Bug] Fix case search in case merge dialog [\#1541](https://github.com/TheHive-Project/TheHive/issues/1541)
- [Bug] Soft-Deleted cases show up as "(Closed at  as  )" in the case list. [\#1543](https://github.com/TheHive-Project/TheHive/issues/1543)
- [Bug] Related cases show only one observable [\#1544](https://github.com/TheHive-Project/TheHive/issues/1544)
- [Bug] An user can create a task even if it doesn't the permission [\#1545](https://github.com/TheHive-Project/TheHive/issues/1545)
- [Bug] Wrong stats url on user and audit [\#1546](https://github.com/TheHive-Project/TheHive/issues/1546)
- [Bug] Add DATETIME information to each task log [\#1547](https://github.com/TheHive-Project/TheHive/issues/1547)
- [Bug] Custom configuration is not correctly read in docker image [\#1548](https://github.com/TheHive-Project/TheHive/issues/1548)
- [Bug] Typo in MFA onboarding [\#1549](https://github.com/TheHive-Project/TheHive/issues/1549)
- [Bug] New custom fields doesn't appear in search criteria [\#1550](https://github.com/TheHive-Project/TheHive/issues/1550)
- [Bug] Custom Field Order ignored [\#1552](https://github.com/TheHive-Project/TheHive/issues/1552)
- [Bug] Additional Fields are discarded during merge [\#1553](https://github.com/TheHive-Project/TheHive/issues/1553)
- [Bug] Unable to list alerts in case's related alerts section [\#1554](https://github.com/TheHive-Project/TheHive/issues/1554)
- [Bug] Deleting the first case breaks the the audit flow until the next restart [\#1556](https://github.com/TheHive-Project/TheHive/issues/1556)
- [Bug] Issues surrounding Alerts merging [\#1557](https://github.com/TheHive-Project/TheHive/issues/1557)
- [Bug] Uncaught exception with duplicate mail type observables when added to case [\#1561](https://github.com/TheHive-Project/TheHive/issues/1561)
- [Bug] Case Tasks get deleted if not started [\#1565](https://github.com/TheHive-Project/TheHive/issues/1565)
- [Bug] Can't export Case tags to MISP event [\#1566](https://github.com/TheHive-Project/TheHive/issues/1566)
- [Bug]The link to similar observable in observable details page doesn't work [\#1567](https://github.com/TheHive-Project/TheHive/issues/1567)
- [Bug] TheHive4 'follow/unfollow' API doesn't return alert objects like TheHive3 does [\#1571](https://github.com/TheHive-Project/TheHive/issues/1571)
- [Bug] Alert Custom Field with integer value [\#1588](https://github.com/TheHive-Project/TheHive/issues/1588)
- [Bug] Tag filter is broken [\#1590](https://github.com/TheHive-Project/TheHive/issues/1590)
- [Bug] Admin user does not have the right to list users of other organisations [\#1592](https://github.com/TheHive-Project/TheHive/issues/1592)
- [Bug] Add missing query operations [\#1599](https://github.com/TheHive-Project/TheHive/issues/1599)
- [Bug] Fix configuration sample [\#1600](https://github.com/TheHive-Project/TheHive/issues/1600)
- [Bug] Analyzer tags are removes if Cortex job fails [\#1610](https://github.com/TheHive-Project/TheHive/issues/1610)
- [Bug] deleted Tasks displayed in MyTasks [\#1612](https://github.com/TheHive-Project/TheHive/issues/1612)
- [Bug] the "_in" query operator doesn't work [\#1617](https://github.com/TheHive-Project/TheHive/issues/1617)
- [Bug] Sort filter field dropdowns [\#1630](https://github.com/TheHive-Project/TheHive/issues/1630)
- [Bug] Alert imported multiple times [\#1631](https://github.com/TheHive-Project/TheHive/issues/1631)
- [Bug] Import observables from analyzer report is broken [\#1633](https://github.com/TheHive-Project/TheHive/issues/1633)
- [Bug] Import observable from a zip archive doesn't work [\#1634](https://github.com/TheHive-Project/TheHive/issues/1634)
- [Bug] Case handling duration attributes are not working in time based dashboard widgets [\#1635](https://github.com/TheHive-Project/TheHive/issues/1635)
- [Bug] Fix custom field in filter forms [\#1636](https://github.com/TheHive-Project/TheHive/issues/1636)
- [Bug] It is possible to add an identical file observable several times in a case [\#1643](https://github.com/TheHive-Project/TheHive/issues/1643)
- [Bug] Hash observables are not correctly export to MISP [\#1644](https://github.com/TheHive-Project/TheHive/issues/1644)

## [4.0.0](https://github.com/TheHive-Project/TheHive/milestone/59) (2020-07-24)

**Implemented enhancements:**

- No longer possible to force usage of a case template (ui setting is missing) [\#1239](https://github.com/TheHive-Project/TheHive/issues/1239)
- Make user management list paginable and sortable with default sort of username [\#1332](https://github.com/TheHive-Project/TheHive/issues/1332)
- Cursor is set wrong on new-Case -> severity [\#1373](https://github.com/TheHive-Project/TheHive/issues/1373)
- [Enhancement] Prevent link with "admin" organisation [\#1395](https://github.com/TheHive-Project/TheHive/issues/1395)
- [Enhancement] An user should not be able to lock himself [\#1396](https://github.com/TheHive-Project/TheHive/issues/1396)
- Performance - Don't load stats if not displayed [\#1401](https://github.com/TheHive-Project/TheHive/issues/1401)
- [RBAC] Add routes guard configuration to secure routes [\#1403](https://github.com/TheHive-Project/TheHive/issues/1403)
- [Enhancement] Add checks for database integrity [\#1404](https://github.com/TheHive-Project/TheHive/issues/1404)
- Use Query APIs in list pages [\#1410](https://github.com/TheHive-Project/TheHive/issues/1410)
- Improve autocomplete queries for tags [\#1411](https://github.com/TheHive-Project/TheHive/issues/1411)
- [Enhancement] Add ability to add tasks in case creation API [\#1414](https://github.com/TheHive-Project/TheHive/issues/1414)
- Improve user details caching [\#1418](https://github.com/TheHive-Project/TheHive/issues/1418)
- Add bulk edit in cases list [\#1423](https://github.com/TheHive-Project/TheHive/issues/1423)
- Use a responder selector window instead of dynamic dropdown menues [\#1431](https://github.com/TheHive-Project/TheHive/issues/1431)
- Show sharing summary in task and observable lists [\#1437](https://github.com/TheHive-Project/TheHive/issues/1437)
- Add some quick filters in tasks list [\#1438](https://github.com/TheHive-Project/TheHive/issues/1438)
- Use assignable users API to populate assignee options [\#1444](https://github.com/TheHive-Project/TheHive/issues/1444)
- Migrate the stats widgets on listing pages [\#1446](https://github.com/TheHive-Project/TheHive/issues/1446)

**Closed issues:**

- Default Dashboards are missing [\#1240](https://github.com/TheHive-Project/TheHive/issues/1240)

**Fixed bugs:**

- [Bug] Migration issues from ES to Cassandra [\#1340](https://github.com/TheHive-Project/TheHive/issues/1340)
- [Bug] Deleting and observable doesn't refresh the list [\#1355](https://github.com/TheHive-Project/TheHive/issues/1355)
- [Bug] Limiting admin rights breaks front end [\#1368](https://github.com/TheHive-Project/TheHive/issues/1368)
- [Bug] Imported Dashboards from TH3 doesn't work [\#1371](https://github.com/TheHive-Project/TheHive/issues/1371)
- [Bug] Top 5 tags in Case -> Stats aren't correctly ordered [\#1372](https://github.com/TheHive-Project/TheHive/issues/1372)
- [Bug] Migration of usernames from ES to Cassandra [\#1374](https://github.com/TheHive-Project/TheHive/issues/1374)
- [Bug] Switching User Organisation failes using header variable authentication [\#1375](https://github.com/TheHive-Project/TheHive/issues/1375)
- [Bug] Tags gets wrong renamed [\#1376](https://github.com/TheHive-Project/TheHive/issues/1376)
- [Bug] MISP integration alert link generated incorrectly [\#1378](https://github.com/TheHive-Project/TheHive/issues/1378)
- [Bug] CustomFields does not appear sorted in the case template [\#1383](https://github.com/TheHive-Project/TheHive/issues/1383)
- [Bug] Users in Admin-Org are not allowed to switch to any other org [\#1385](https://github.com/TheHive-Project/TheHive/issues/1385)
- [Bug] Custom Observable Types can be created multiple-times with the same name [\#1387](https://github.com/TheHive-Project/TheHive/issues/1387)
- [Bug] Issues during Migration - Some Observables are missing [\#1388](https://github.com/TheHive-Project/TheHive/issues/1388)
- [Bug] Proxy configuration is not correctly parsed [\#1392](https://github.com/TheHive-Project/TheHive/issues/1392)
- [Bug] Handle 401 on route failure [\#1402](https://github.com/TheHive-Project/TheHive/issues/1402)
- [Bug] Delete case api fails [\#1405](https://github.com/TheHive-Project/TheHive/issues/1405)
- Fix the filter preview deletion button [\#1412](https://github.com/TheHive-Project/TheHive/issues/1412)
- Fix OAuth redirect handling from Javascript [\#1420](https://github.com/TheHive-Project/TheHive/issues/1420)
- [Bug] Error when exporting a case with severity Critical in MISP [\#1424](https://github.com/TheHive-Project/TheHive/issues/1424)
- [Bug] Cases owned by non-linked organisations visible to all organisations, potential data leakage [\#1427](https://github.com/TheHive-Project/TheHive/issues/1427)
- [Bug] TheHive doesn't start correctly [\#1429](https://github.com/TheHive-Project/TheHive/issues/1429)
- [Bug] Permission is not correctly checked for MISP export [\#1432](https://github.com/TheHive-Project/TheHive/issues/1432)
- Observable type deletion doesn't wait for the confirmation [\#1433](https://github.com/TheHive-Project/TheHive/issues/1433)
- Fix rendering of jobs in search section [\#1434](https://github.com/TheHive-Project/TheHive/issues/1434)
- Remove obsolete options in Search page [\#1436](https://github.com/TheHive-Project/TheHive/issues/1436)
- [Bug] Click on dashboards to access filtered data [\#1445](https://github.com/TheHive-Project/TheHive/issues/1445)
- [Bug] Pivoting from dashboard to search page is loosing the date filter [\#1448](https://github.com/TheHive-Project/TheHive/issues/1448)
- [Bug] Series' filters in dashboard widgets are taken into account [\#1449](https://github.com/TheHive-Project/TheHive/issues/1449)

## [4.0.0-RC3](https://github.com/TheHive-Project/TheHive/milestone/58) (2020-05-27)

**Implemented enhancements:**

- [Feature] Show case sharing information on main case overview page [\#1277](https://github.com/TheHive-Project/TheHive/issues/1277)
- [Feature] Allow users to be part of multiple organisations [\#1316](https://github.com/TheHive-Project/TheHive/issues/1316)
- [Enhancement] Hide multifactor option in user-dialog if Enable Multi-Factor Authentication is disabled. [\#1317](https://github.com/TheHive-Project/TheHive/issues/1317)
- [Feature] Authentication API should return user information [\#1346](https://github.com/TheHive-Project/TheHive/issues/1346)
- [Enhancement] Enrich queries [\#1353](https://github.com/TheHive-Project/TheHive/issues/1353)

**Fixed bugs:**

- [Bug] Unable to add new datatypes [\#1288](https://github.com/TheHive-Project/TheHive/issues/1288)
- [Bug] Unable to bulk delete an alert [\#1310](https://github.com/TheHive-Project/TheHive/issues/1310)
- [Bug] importing alert as template not working [\#1311](https://github.com/TheHive-Project/TheHive/issues/1311)
- [Bug] Tasks not displayed when importing alert into case with case template [\#1312](https://github.com/TheHive-Project/TheHive/issues/1312)
- [Bug] WebHook creation does not work [\#1318](https://github.com/TheHive-Project/TheHive/issues/1318)
- [Bug] Opening Analyzer Templates without Cortex brings error message [\#1319](https://github.com/TheHive-Project/TheHive/issues/1319)
- [Bug] Case Statistics does not correctly display top 5 tags  [\#1320](https://github.com/TheHive-Project/TheHive/issues/1320)
- [Bug] Importing of some user failes [\#1323](https://github.com/TheHive-Project/TheHive/issues/1323)
- [Bug] invisible dashborards [\#1324](https://github.com/TheHive-Project/TheHive/issues/1324)
- [Bug] Assignee List in Case and Tasks is no longer sorted Alphabetical [\#1327](https://github.com/TheHive-Project/TheHive/issues/1327)
- [Bug] Sorting in Observables of a case does not work [\#1328](https://github.com/TheHive-Project/TheHive/issues/1328)
- [Bug] Read-only has options to edit task-logs [\#1334](https://github.com/TheHive-Project/TheHive/issues/1334)
- [Bug] Adding a custom-field on an open case requires a reload, otherwise field is not visible [\#1336](https://github.com/TheHive-Project/TheHive/issues/1336)
- [Bug] severity change when create new case don't work [\#1338](https://github.com/TheHive-Project/TheHive/issues/1338)
- [Bug] The filter operator "_child" is missing [\#1344](https://github.com/TheHive-Project/TheHive/issues/1344)
- [Bug] Webhook compatibility issues on custom-fields [\#1345](https://github.com/TheHive-Project/TheHive/issues/1345)
- [Bug] Object sent to responder doesn't contain parent [\#1348](https://github.com/TheHive-Project/TheHive/issues/1348)
- [Bug] Show Sharing link to all users [\#1351](https://github.com/TheHive-Project/TheHive/issues/1351)
- [Bug] Unable to create case or alert using integer custom field [\#1356](https://github.com/TheHive-Project/TheHive/issues/1356)
- [Bug] Get observables of a case using API not working [\#1357](https://github.com/TheHive-Project/TheHive/issues/1357)
- [Bug] OAuth2 authentication doesn't redirect to home page on success [\#1360](https://github.com/TheHive-Project/TheHive/issues/1360)
- [Bug] Confusion on same alert on different organisations [\#1361](https://github.com/TheHive-Project/TheHive/issues/1361)
- [Bug] Search link to observable does not work [\#1365](https://github.com/TheHive-Project/TheHive/issues/1365)
- [Bug] Unable to vienw analysis report from observable list [\#1366](https://github.com/TheHive-Project/TheHive/issues/1366)
- [Bug] MISP export succeeds but show an error message [\#1367](https://github.com/TheHive-Project/TheHive/issues/1367)
- [Bug] rc3 migration script failure [\#1369](https://github.com/TheHive-Project/TheHive/issues/1369)
- [Bug] set HTTP redirect correctly when behind a reverse proxy  [\#1370](https://github.com/TheHive-Project/TheHive/issues/1370)

## [4.0.0-RC2](https://github.com/TheHive-Project/TheHive/milestone/54) (2020-05-07)

**Implemented enhancements:**

- Custom severity levels for alerts and cases [\#363](https://github.com/TheHive-Project/TheHive/issues/363)
- A (received) Shared Case is displayed as sender/owner [\#1245](https://github.com/TheHive-Project/TheHive/issues/1245)
- FR: Alignment of case custom-fields (metrics) [\#1246](https://github.com/TheHive-Project/TheHive/issues/1246)
- Add information about the age of a Case  [\#1257](https://github.com/TheHive-Project/TheHive/issues/1257)
- Add support to multi-factor authentication [\#1303](https://github.com/TheHive-Project/TheHive/issues/1303)
- Add support to webhooks [\#1306](https://github.com/TheHive-Project/TheHive/issues/1306)

**Closed issues:**

- [Bug] Attachment stored in thehive but not in configured file-storage [\#1244](https://github.com/TheHive-Project/TheHive/issues/1244)

**Fixed bugs:**

- [Bug] TH doesn't find cases related to an alert's artifacts [\#1236](https://github.com/TheHive-Project/TheHive/issues/1236)
- [Bug] Creation of multiple user with same login within same org [\#1237](https://github.com/TheHive-Project/TheHive/issues/1237)
- Date is now a required attribute for generating an Alert [\#1238](https://github.com/TheHive-Project/TheHive/issues/1238)
- [Bug] Case Template default values can't be set during template creation [\#1241](https://github.com/TheHive-Project/TheHive/issues/1241)
- SearchSrv.NotFoundError  [\#1242](https://github.com/TheHive-Project/TheHive/issues/1242)
- Assignee is not changeable [\#1243](https://github.com/TheHive-Project/TheHive/issues/1243)
- [Bug] In TheHive, a user is a member of one or more organisations. One user has a profile for each organisation and can have different profiles for different organisations.  [\#1247](https://github.com/TheHive-Project/TheHive/issues/1247)
- [Bug] Unable to save new or imported dashboards in 4.0-RC1 [\#1250](https://github.com/TheHive-Project/TheHive/issues/1250)
- [Bug] Header Variable authentication does not work [\#1251](https://github.com/TheHive-Project/TheHive/issues/1251)
- Filtering by custom fields returns no results [\#1252](https://github.com/TheHive-Project/TheHive/issues/1252)
- Cannot Deleted user - Error "OrgUserCtrl: org.thp.thehive.models.User not found" [\#1253](https://github.com/TheHive-Project/TheHive/issues/1253)
- [Bug] Error while importing Alert in TH4 [\#1255](https://github.com/TheHive-Project/TheHive/issues/1255)
- [Bug] Cortex errors [\#1270](https://github.com/TheHive-Project/TheHive/issues/1270)
- [Bug] error when closing a reopened case [\#1271](https://github.com/TheHive-Project/TheHive/issues/1271)
- [Bug] Unable to rename/update case template Name field [\#1275](https://github.com/TheHive-Project/TheHive/issues/1275)
- [Bug] Wrong dataType sent to Cortex (responders) [\#1279](https://github.com/TheHive-Project/TheHive/issues/1279)
- [Bug] Changing task name removes other tasks [\#1281](https://github.com/TheHive-Project/TheHive/issues/1281)
- [Bug] Disable deleting a share with owner = true [\#1283](https://github.com/TheHive-Project/TheHive/issues/1283)
- [Bug] Responder actions not displayed in Case, Task and Observable pages [\#1300](https://github.com/TheHive-Project/TheHive/issues/1300)
- [Bug] Custom field should be readonly [\#1307](https://github.com/TheHive-Project/TheHive/issues/1307)
- [Bug] Unable to display long analyzer report from observables list [\#1309](https://github.com/TheHive-Project/TheHive/issues/1309)
