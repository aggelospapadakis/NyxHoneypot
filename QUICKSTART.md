# Quick start (Docker)

This replaces the manual, multi-step install in `SETUP.md` with one command.
Everything here runs the same real source code described in `README.md` —
nothing was rewritten or simplified to make it fit in a container.

## Requirements

- A Linux host with nftables support (a small cloud VM is fine: 1-2 vCPU and
  2 GB RAM is enough for the core stack; add about 1 GB more if you turn on
  the observability profile). Production runs Debian 13.
- Docker + the Docker Compose plugin (`docker compose version` should work)
- A persistent systemd journal (`/var/log/journal`) if you want the
  observability stack's `portscan` and `fakeshell-log` streams
- The decoy ports open to the internet in your cloud firewall: 21, 23,
  69/udp, 80, 123/udp, 443, 1433, 2200, 2222, 3306, 3389, 5000, 5060/udp,
  6379, 8000, 8001, 8080, 8443, 8888 and 9418. Your real SSH (22) must
  **not** be open to the internet. **[DEPLOYMENT.md](DEPLOYMENT.md)** has
  the firewall rules (Google Cloud commands included), IAP-only admin SSH,
  and a pre-flight security checklist.

**The `scanwatch` service changes the host firewall**, as production's
scanwatch.service does. It logs every new (source, port) as a `PORTHIT`
kernel line and silently drops every inbound port that isn't a decoy or 22,
including anything else you run on the host. Its rules are removed when the
container stops. See `PARITY.md` for how this release maps to production.

## Run it

```bash
git clone https://github.com/aggelospapadakis/NyxHoneypot.git
cd NyxHoneypot
cp .env.example .env    # no edits needed for the core honeypot
docker compose up -d
```

That's it. OpenCanary, the real fakeshell decoy shells, webtrap, the passive
campaign correlator (every 15 minutes), the wordlist tailer, scanwatch and
nightly log rotation are now running. Everything they record goes to the
`oc-logs`, `honeypot-logs` and `webtrap-logs` Docker volumes. The decoy
shell's prompt-injection tripwire, which flags AI-agent attackers, is on by
default (`LLM_TRIPWIRE_ENABLED`; see README.md).

## Optional features

Each is off until you configure it in `.env` and start its profile.
**[CONFIGURATION.md](CONFIGURATION.md)** covers each one step by step: where
to get the API key or token, what to put in `.env`, and how to check it
works.

| Feature | `.env` settings | Start with |
|---|---|---|
| Telegram alerts (CRITICAL/HIGH immediately, `/logs <id>` to fetch evidence) | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | `docker compose --profile alerting up -d` |
| AbuseIPDB reporting every 15 min (dry run until `--send`) | `ABUSEIPDB_API_KEY`, `REPORTER_ARGS` | `docker compose --profile reporting up -d` |
| Let's Encrypt certificate for webtrap (domain or IP, auto-renewed) | `LETSENCRYPT_DOMAIN` or `LETSENCRYPT_IP`, `LETSENCRYPT_EMAIL`, `LETSENCRYPT_STAGING` | `docker compose --profile letsencrypt up -d` |
| Grafana dashboard (Loki + Alloy), localhost-only | `GRAFANA_ADMIN_PASSWORD` | `docker compose --profile observability up -d` |
| Honeytoken beacon in the decoy shell | `BEACON_HOST` | `docker compose up -d` |
| Real admin SSH reachable only from one range | `SCANWATCH_ADMIN_SSH_CIDR` | `docker compose up -d` |

To keep profiles on permanently, list them in `.env`, e.g.
`COMPOSE_PROFILES=alerting,observability`. A plain `docker compose up -d`
then starts them too.

## Checking it's alive

```bash
docker compose ps
docker compose logs -f opencanary
docker compose logs -f fakeshell-ssh
```

A quick self-test from another machine:

```bash
ssh -p 2222 anything@<host>          # should drop you into the real decoy shell
nc <host> 21                          # should print "220 FTP server ready" (OpenCanary)
nc -w 5 <host> 2223                   # should time out: OpenCanary's SSH canary runs, but scanwatch filters it, as in production
```

## No secrets in the image, ever

Every Dockerfile in this repo installs production's own source (byte-identical,
see `PARITY.md`) and nothing else. Telegram tokens, the AbuseIPDB key and
the Grafana password are never written into a Dockerfile, never baked into an image layer,
and never committed — they only ever exist in your own `.env` file (which
`.gitignore` excludes) and are passed in at container start as environment
variables. `docker history <image>` on any image built from this repo will
not show a secret, because there isn't one to show.

## Stopping / removing

```bash
docker compose --profile '*' down      # stop everything (all profiles), keep logs/state in the named volumes
docker compose --profile '*' down -v   # stop everything AND delete the logs/state volumes (certificates included)
```
