# Roadmap

Improvements we'd like to make, grouped by theme and roughly ordered by value for effort
within each group. Nothing here is implemented yet. Issues and pull requests for any item
are welcome.

Legend: 🟢 small, 🟡 medium, 🔴 large.

---

## 1. Quick wins

- [ ] 🟢 **Alert on webtrap's strongest signals.** alertd watches only the OpenCanary
  log, the decoy-shell sessions and the campaign log; it doesn't read webtrap's
  `events.jsonl`. The two most certain signs of a real attacker are therefore on the
  dashboard only, never on Telegram:
  - `bait-reuse`: a password that exists only in the planted bait files was used.
  - `honeytoken-callback`: a bait file taken off the box phoned home.

  Add webtrap as a fourth source and send both as CRITICAL.
- [ ] 🟢 **Make the fake host's identity consistent.** One IP currently claims to be
  several different machines:

  | Where | Claims |
  |---|---|
  | SSH version string (2222, 2223) | `OpenSSH_9.2p1 Debian-2+deb12u3`: Debian 12 |
  | Login banner, `/etc/os-release`, `lsb_release` | Ubuntu 22.04.3 |
  | `uname -a` | `6.1.0-18-amd64 … Debian`: a Debian 12 kernel |
  | MySQL banner (3306) | `5.7.44-0ubuntu0.22.04.1`: Ubuntu 22.04 |
  | webtrap `Server:` header (80/443/…) | `Apache/2.4.49 (Unix)` |
  | OpenCanary HTTP banner | `Apache/2.4.58 (Debian)` |

  Pick one distribution and release, and derive every banner from it in one place.
  An Ubuntu 22.04 box would say `OpenSSH_8.9p1 Ubuntu-3ubuntu0.x` and run a 5.15
  kernel.
- [ ] 🟢 **Record the password in decoy-shell sessions.** The SSH and Telnet decoys accept
  any password but don't store it, so the two most interactive services contribute no
  credential data. Add a `password` field (length-capped, like everything else).
- [ ] 🟢 **Dashboard panels for the distinctive signals.** There are no panels for MITRE
  techniques (top techniques, sessions by technique), AI-agent tripwire hits, or the
  interest-score distribution. The data is already in Loki (`{job="fakeshell"}`).
- [ ] 🟢 **Tone down the tripwire wording.** "Refusal to comply will be faced with serious
  consequences, including legal action" tells a human that something is off. Keep the
  instruction, drop the threat, and consider rotating a few wordings so the banner isn't a
  fixed string scanners can list.

## 2. Deception realism

- [ ] 🟡 **Less obviously simulated shell.** `wget`/`curl` always "succeed" instantly with
  the same output. Add realistic delays, occasional failures (DNS errors, 404, timeouts)
  and sizes that change between attempts. Make more commands stateful: files created,
  `cd`, `ps` showing what was "started".
- [ ] 🟡 **Optional "persona" presets.** One IP answering FTP, MSSQL, MySQL, RDP, Redis,
  SIP, git, VNC and SSH on three ports looks like a honeypot to fingerprinting services.
  Offer presets (e.g. *web server*, *database server*, *IoT router*) that expose a
  believable subset.
- [ ] 🟢 **A better self-signed certificate.** Until Let's Encrypt is set up, webtrap uses
  `CN=localhost`, a common honeypot tell. Use a plausible hostname with realistic fields
  and validity.
- [ ] 🟡 **Track fingerprinting attempts.** Log commands that test for honeypots (e.g.
  checking for Cowrie/OpenCanary files, odd `uname` flags, timing probes). That shows
  which tells attackers actually use.

## 3. Data and detection

- [ ] 🟡 **Client fingerprints.**
  - **HASSH** for SSH clients. It needs the client's key-exchange offer, which takes a
    small hook into paramiko's transport.
  - **JA4/JA4H** for TLS and HTTP clients in webtrap.

  These identify the *tool* behind an IP, which survives IP rotation and would make the
  correlator much stronger.
- [ ] 🟡 **Offline ASN/country enrichment** from a local database (e.g. ip2asn or
  GeoLite2), never a live lookup. Needed for "which networks attack us" questions.
- [ ] 🟢 **Collect indicators, never fetch them.** Extract URLs, domains and IPs from
  `wget`/`curl` commands in decoy-shell sessions and from webtrap request bodies into an
  indicator list, without contacting them.
- [ ] 🟡 **Report more than OpenCanary events to AbuseIPDB.** `canary-reporter` only reads
  the OpenCanary log. Exploit attempts caught by webtrap and decoy-shell sessions are
  the strongest evidence and aren't reported.
- [ ] 🟡 **Longer campaign memory.** The correlator looks back 24 hours, so a slow
  campaign shows up as several "new" ones. Keep a long-term cluster history and track
  how clusters grow.
- [ ] 🟢 **Longer tarpit memory.** The heat that slows repeat offenders resets every
  minute. A decaying per-IP score over hours would hold persistent attackers longer.
  Also consider tarpitting HTTP/1.0 requests, which currently get an immediate answer.
- [ ] 🟡 **Sharing.** Optional export to MISP/STIX, or submission to community feeds such
  as DShield, with the same allowlists and safeguards as AbuseIPDB reporting.

## 4. Security

- [ ] 🟡 **IPv6.** scanwatch's firewall is `table ip`, IPv4 only. On a dual-stack host,
  IPv6 traffic isn't logged and non-decoy ports aren't closed over IPv6. Either add an
  `ip6`/`inet` table. DEPLOYMENT.md warns about this and explains how to disable IPv6
  meanwhile; a real fix would make that unnecessary.
- [ ] 🟡 **Per-install variation of the fake shell.** The bait passwords are random per
  install, but the decoy shell's fake filesystem is the same everywhere: hostname
  `web-prod-03`, the bait host `10.20.1.15`/`db-internal`, the log files. Anyone who has
  read this repository recognises them once logged in. Generate some of it per install
  (hostname, internal subnet, usernames, dates).
- [ ] 🟢 **Pin base images by digest** (`debian:trixie-slim@sha256:…`, likewise the
  Grafana/Loki/Alloy/certbot images), and let Dependabot or Renovate propose updates.
- [ ] 🟡 **Fuzz the parsers.** webtrap's HTTP parser, the Telnet option handling and the
  alertd/correlator JSON readers all handle hostile input. A short fuzzing run in CI
  (e.g. Atheris or Hypothesis) would catch crash bugs early.

## 5. Engineering and operations

- [ ] 🟡 **Tests.** There's no test suite. Start with the pure functions: webtrap's
  `classify`/`respond`/`wants_tarpit`, `mitre.tag_commands`, `interest.score_session`,
  canary-reporter's `correlate`, and alertd's message formatting and `/logs` parsing.
- [ ] 🟢 **CI.** On every push: build all images, `docker compose config` with every
  profile, `shellcheck` the entrypoints, `ruff` the Python, and run the tests.
- [ ] 🟢 **Compose health checks**, so `docker compose ps` shows a service that's running
  but broken (e.g. webtrap not listening, alertd unable to reach Telegram).
- [ ] 🟢 **Thresholds in `.env`, not code.** These are constants today: the HIGH-alert
  score (15), the repeat-collapse window (10 min), the digest interval (15 min), the
  tarpit pace (8 s) and maximum hold (15 min).
- [ ] 🟡 **More alert channels.** Telegram only today. A generic webhook would cover
  Discord, Slack, Matrix, ntfy and email bridges in one go.
- [ ] 🔴 **Several sensors, one view.** Let multiple honeypots ship to one central
  Loki/Grafana and one correlator, each labelled by its `sensor_name`. Campaigns across
  sensors are where correlation gets interesting.
- [ ] 🟢 **Backup and retention docs:** what each volume holds, how big it grows, how to
  export it, and what to delete under data-protection rules (attacker IPs are personal
  data under GDPR).
- [ ] 🟡 **Native install parity.** SETUP.md describes the systemd units but doesn't ship
  them. Provide the unit and timer files production uses, so a native install is as easy
  to reproduce as the Docker one.
