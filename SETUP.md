# Manual setup (no Docker)

This is the native, one-service-per-systemd-unit install. If you just want the whole stack
running with one command, use [QUICKSTART.md](QUICKSTART.md) instead — every Dockerfile in
this repo runs exactly the commands below, just inside a container.

Production runs on Debian 13 (trixie) with its system Python 3.13. Run everything as a
dedicated, unprivileged user per service where shown — none of these need root once their
ports are bound (use `setcap` or a systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE` drop-in
if you need to bind ports <1024 as a non-root user). [PARITY.md](PARITY.md) lists production's
systemd units, users, limits and schedules; the Docker release reproduces them.

## 0. Before you start

Read [DEPLOYMENT.md](DEPLOYMENT.md) first: cloud firewall rules, IAP-only admin SSH, and
running the VM without a service account apply to a native install exactly as to Docker.

- **Don't repurpose port 22.** If this host has a real admin SSH daemon, leave it alone and
  firewall it to your own management IPs only. The fakeshell SSH decoy below binds its own
  port (2222 in the examples); OpenCanary's SSH *canary* (banner-only, no shell) binds a third,
  separate port.
- Pick one directory for logs, e.g. `/var/log/honeypot` and `/var/log/webtrap`, and
  `/var/tmp` for OpenCanary's own log (`opencanary.conf`'s default). The commands below use
  those paths; change them consistently if you'd rather use something else.

## 1. OpenCanary (protocol decoys)

Production installs OpenCanary into its own venv with an exact, verified dependency set and
one local patch:

```bash
sudo apt-get install -y python3-venv
sudo python3 -m venv /opt/opencanary/env
sudo /opt/opencanary/env/bin/pip install --no-deps -r opencanary/requirements.txt
# production's patch for Twisted >= 26.10 (see the comment inside the file):
sudo cp opencanary/patches/ssh.py /opt/opencanary/env/lib/python3.13/site-packages/opencanary/modules/ssh.py
sudo mkdir -p /etc/opencanaryd
sudo cp opencanary/opencanary.conf /etc/opencanaryd/opencanary.conf
# systemd unit (User=opencanary, AmbientCapabilities=CAP_NET_BIND_SERVICE):
# ExecStart=/opt/opencanary/env/bin/python3 -B /opt/opencanary/env/bin/twistd -n --pidfile= --syslog --prefix=opencanaryd -y /opt/opencanary/env/bin/opencanary.tac
```

Production deliberately doesn't install the `required-for-snmp` extra, so OpenCanary skips the
SNMP module ("Can't import SNMP") and nothing listens on 161/udp. Production also disables
`portscan.enabled` in the conf: the scanwatch firewall below is the port-scan sensor.

## 2. fakeshell (interactive decoy SSH / Telnet)

```bash
sudo apt-get install -y python3-paramiko        # production: Debian's paramiko 3.5.1
sudo cp -r fakeshell/fakeshell /opt/fakeshell   # run from /opt (WorkingDirectory=/opt)
sudo mkdir -p /etc/honeypot /var/log/honeypot
sudo ssh-keygen -t rsa -b 2048 -f /etc/honeypot/fakeshell_host_key -N ""   # once, keep it stable

# SSH decoy shell, port 2222:
python3 -B -m fakeshell.ssh_server
# Telnet decoy shell, port 23:
python3 -B -m fakeshell.telnet_server
```

Run each as its own systemd unit (`WorkingDirectory=/opt` so the `fakeshell.*` package import
resolves), and rotate `/var/log/honeypot/fakeshell-sessions.jsonl` with `logrotate/fakeshell`
copied to `/etc/logrotate.d/fakeshell`. The host key at `/etc/honeypot/fakeshell_host_key`
should persist across restarts/reinstalls — generating a new one every restart is a detectable
tell to anyone fingerprinting the decoy.

## 3. webtrap (HTTP/HTTPS decoy + tarpit)

```bash
cd webtrap
sudo mkdir -p /etc/webtrap /var/log/webtrap /var/lib/webtrap-acme/.well-known/acme-challenge
# Self-signed, good enough to start:
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout /etc/webtrap/key.pem -out /etc/webtrap/cert.pem -subj "/CN=localhost"
# This install's own bait passwords, created once (keep the file across reinstalls):
sudo python3 -I -B webtrap.py --write-bait /etc/webtrap/bait.json

python3 -I -B webtrap.py \
  --cert /etc/webtrap/cert.pem --key /etc/webtrap/key.pem \
  --http 80 8000 8888 \
  --https 443 8443 \
  --ssh-tarpit 2200 \
  --log /var/log/webtrap/events.jsonl \
  --acme-dir /var/lib/webtrap-acme/.well-known/acme-challenge
```

Production loads `webtrap/firewall.nft` first (`ExecStartPre=+/usr/sbin/nft -f /etc/webtrap/firewall.nft`):
at most 20 concurrent connections per source IP on the trap ports, and no new outbound
connections at all for the webtrap user.

For a real certificate instead of self-signed, point a domain at this host and run certbot
against it on a timer (the real deploy renews via a `webtrap-cert.service`/`.timer` pair;
webtrap itself only ever reads `--cert`/`--key` from disk, it doesn't request certificates).

## 4. campaign_correlator (passive session clustering)

```bash
cd correlator
# One-shot batch job — reads a 24h lookback window, appends new/changed
# clusters, exits. Run it on a timer, not as a long-lived daemon:
python3 -I campaign_correlator.py
```

Production runs it from a systemd `.timer` (`OnBootSec=5min`, `OnUnitActiveSec=15min`) calling
a oneshot `.service` (root, `Nice=10`, `IOSchedulingClass=idle`), not as a persistent process.

## 5. opencanary-alertd (optional — Telegram alerts)

```bash
cd alertd
sudo mkdir -p /etc/opencanary-alertd
cat <<JSON | sudo tee /etc/opencanary-alertd/config.json
{ "telegram_bot_token": "<your bot token>", "telegram_chat_id": "<your chat id>" }
JSON
sudo chmod 600 /etc/opencanary-alertd/config.json
python3 alertd.py
```

## 6. canary-reporter (optional — AbuseIPDB + credential-intel dataset)

```bash
cd canary-reporter
mkdir -p /data
# Dry-run (default) — prints what it would report, sends nothing, no API key needed:
python3 send.py /var/tmp/opencanary.log --state /data/state.json
# Live reporting:
python3 send.py /var/tmp/opencanary.log --send --state /data/state.json   # needs ABUSEIPDB_API_KEY env var
# Rolling "credentials actually seen in the wild" dataset:
python3 credential_intel.py --out /data/credential_intel.json
```

Production runs only `send.py` on a timer (`OnCalendar=*:0/15`, `RandomizedDelaySec=60`) as a
dedicated `canary-reporter` user, with `--state /var/lib/canary-reporter/state.json` and extra
arguments from `REPORTER_ARGS`. `credential_intel.py` is run by hand.

## 7. oc-wordlist-tail (optional — passive attacker-credential wordlist builder)

A small, fully network-isolated script: tails the OpenCanary log and appends newly-seen,
deduplicated usernames/passwords to plain-text wordlists. It makes zero network connections
of any kind — lock that down at the systemd level, not just in the code:

```ini
# /etc/systemd/system/oc-wordlist-tail.service
[Service]
User=oc-wordlist
ExecStart=/usr/bin/python3 -B /usr/local/sbin/oc-wordlist-tail.py
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
```

Create the dedicated unprivileged `oc-wordlist` user first, and make sure it can read the
OpenCanary log and write to `/var/lib/opencanary/{username,password}.txt` and nothing else.

## 8. Observability (optional — Grafana + Loki + Alloy)

Production runs Loki 3.7.10, Alloy 1.22.0 and Grafana 13.3.2 from Grafana's apt repository.
See `observability/loki-config.yml`, `observability/config.alloy` and
`observability/provisioning/` for the configs; each one notes the few lines that differ from
production's copy (Docker service names instead of `127.0.0.1`). On a native install, bind Loki's
HTTP/gRPC listeners to `127.0.0.1` and Grafana to `127.0.0.1:3000`. The `alloy` user needs
the `adm`, `systemd-journal` and `webtrap` groups.

## 9. scanwatch (port-scan sensor + firewall) and log rotation

Production loads `scanwatch/scanwatch.nft` from a oneshot `scanwatch.service`. On a native host,
change its `hook prerouting priority -150` to `hook input priority -10` and drop the
Docker-interface/`fib` lines. It logs one `PORTHIT` kernel line per new (source, proto, port)
and drops every non-decoy port. For the OpenCanary log, use `logrotate/opencanary-logrotate.conf`
from a daily timer running as the `opencanary` user.

## Firewall / port table

Open only the ports for the decoys/services you actually enabled. Everything else —
especially your real admin SSH port — should stay restricted to IPs you control.

| Port | Proto | Service | What it is |
|---|---|---|---|
| 21 | TCP | OpenCanary | FTP decoy |
| 23 | TCP | fakeshell | Telnet — **real** interactive decoy shell |
| 69 | UDP | OpenCanary | TFTP decoy |
| 80 | TCP | webtrap | HTTP decoy/tarpit |
| 123 | UDP | OpenCanary | NTP decoy |
| 161 | UDP | OpenCanary | SNMP decoy — enabled in the conf but not running (no scapy extra), as in production |
| 443 | TCP | webtrap | HTTPS decoy/tarpit |
| 1433 | TCP | OpenCanary | MSSQL decoy |
| 2200 | TCP | webtrap | SSH-*looking* tarpit — banner only, not a real shell |
| 2222 | TCP | fakeshell | SSH — **real** interactive decoy shell |
| 2223 | TCP | OpenCanary | SSH canary — banner only; listening but **filtered by scanwatch** in production |
| 2323 | TCP | OpenCanary | Telnet canary — banner only; listening but **filtered by scanwatch** in production |
| 3000 | TCP | Grafana | dashboard UI, bound to 127.0.0.1 only (reach it over an SSH tunnel) |
| 3306 | TCP | OpenCanary | MySQL decoy |
| 3389 | TCP | OpenCanary | RDP decoy |
| 5000 | TCP | OpenCanary | generic decoy |
| 5060 | UDP | OpenCanary | SIP decoy |
| 6379 | TCP | OpenCanary | Redis decoy |
| 8000 | TCP | webtrap | HTTP decoy/tarpit (secondary) |
| 8001 | TCP | OpenCanary | generic decoy |
| 8080 | TCP | OpenCanary | HTTP proxy decoy |
| 8443 | TCP | webtrap | HTTPS decoy/tarpit (secondary) |
| 8888 | TCP | webtrap | HTTP decoy/tarpit (secondary) |
| 9418 | TCP | OpenCanary | git decoy |

Note the three look-alike pairs above (23 vs. 2323, 2222 vs. 2223, 2200) — in each pair only
one port is a real interactive shell; the other(s) are OpenCanary/webtrap banner-only canaries
that log the connection and close.
