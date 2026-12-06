# Production parity

This Docker release reproduces the live production honeypot, a native
systemd install on Debian 13 (trixie). Every row below was checked against
production on 2026-12-06. Source files, configs and the OpenCanary package
were compared by sha256, and listening ports and firewall behaviour were
tested from outside.

## Code and config: byte-identical to production

| Release path | Production path |
|---|---|
| `opencanary/opencanary.conf` | `/etc/opencanaryd/opencanary.conf` |
| `opencanary/patches/ssh.py` | `/opt/opencanary/env/lib/python3.13/site-packages/opencanary/modules/ssh.py` (production's local KEXINIT patch) |
| `opencanary/requirements.txt` | `pip freeze` of `/opt/opencanary/env` (installed with `--no-deps`) |
| `fakeshell/fakeshell/*.py` | `/opt/fakeshell/*.py` |
| `webtrap/firewall.nft` | `/etc/webtrap/firewall.nft` |
| `correlator/campaign_correlator.py` | `/opt/correlator/campaign_correlator.py` |
| `alertd/alertd.py` | `/opt/opencanary-alertd/alertd.py` |
| `canary-reporter/credential_intel.py`, `scanners.txt` | `/opt/canary-reporter/` |
| `oc-wordlist-tail/oc-wordlist-tail.py` | `/usr/local/sbin/oc-wordlist-tail.py` |
| `logrotate/opencanary-logrotate.conf`, `logrotate/fakeshell` | `/etc/opencanary-logrotate.conf`, `/etc/logrotate.d/fakeshell` |
| `observability/dashboards/dashboard.json` | `/var/lib/grafana/dashboards/dashboard.json` |
| `observability/provisioning/dashboards/honeypot.yaml` | `/etc/grafana/provisioning/dashboards/honeypot.yaml` |

These three are production's files with only container addressing changed.
Each change is commented in the file:

- `observability/config.alloy`: Loki URL, plus the fakeshell journal match
  (`CONTAINER_NAME` instead of `_SYSTEMD_UNIT`)
- `observability/loki-config.yml`: listen address and data path
- `observability/provisioning/datasources/honeypot.yaml`: Loki URL

`canary-reporter/rules.toml`, `send.py` and `correlate.py` are production's
files with only the sensor name changed. Production's own name became the
placeholder `CHANGE-ME`, so an installer never reports publicly under
someone else's name, and `send.py` refuses `--send` until it is changed.
Rules, thresholds and categories are unchanged.

`webtrap/webtrap.py` is production's file with one change: the three bait
passwords in the fake `.env`, `config.json` and `.aws/credentials` are no
longer fixed in the source. Each install generates its own once
(`--write-bait`, run by the entrypoint) and keeps them in
`/etc/webtrap/bait.json`, and the bait-reuse detector matches those values.
With a public repository, fixed values would identify every install from a
single request and let anyone fake a bait-reuse hit. The rest of the file is
unchanged.

## Runtime

| | Production | Release |
|---|---|---|
| OS / Python | Debian 13, python3 3.13.5-1 | `debian:trixie-slim`, same python3 package |
| fakeshell SSH stack | python3-paramiko 3.5.1-3, cryptography 43.0.0, bcrypt 4.2.0, PyNaCl 1.5.0 (Debian) | same Debian packages |
| OpenCanary | 0.9.10 in a venv, Twisted 26.10.0 and the rest of the frozen set, patched `ssh.py`, no SNMP extra | identical venv contents (all 236 package files match) |
| Loki / Alloy / Grafana | 3.7.10 / 1.22.0 / 13.3.2 | `grafana/loki:3.7.10` / `grafana/alloy:v1.22.0` / `grafana/grafana:13.3.2` |
| fakeshell host key | RSA 2048 | RSA 2048, generated once per volume |

## systemd units → services

| Production unit | Release service | Notes |
|---|---|---|
| `opencanary.service` (User=opencanary, IPAddressDeny=localhost link-local, MemoryMax=500M, TasksMax=128) | `opencanary` | uid 994. The IP-deny rules are loaded into the container's network namespace. Loki/Grafana are on a network it isn't attached to. Same `twistd -n -y opencanary.tac` command line, minus `--syslog`. |
| `fakeshell.service` / `fakeshell-telnet.service` (User=fakeshell, 128M, 40% CPU, 16 tasks, 512 files) | `fakeshell-ssh` / `fakeshell-telnet` | uid 991, same limits. The SSH decoy's stdout goes to the host journal (journald log driver), where Alloy picks it up as `job="fakeshell-log"`. |
| `webtrap.service` (+ `firewall.nft`: ≤20 conns/IP, no outbound connections; 256M, 60% CPU, 32 tasks) | `webtrap` | uid 992. Production's `firewall.nft` is loaded into the container's network namespace before start, then `NET_ADMIN` is dropped. Same arguments, UMask 0027. A small root supervisor restarts webtrap.py for new certificates, as production's `Restart=always` + deploy hook do. |
| `oc-wordlist-tail.service` (IPAddressDeny=any) | `oc-wordlist-tail` | uid 993, `network_mode: none` |
| `campaign-correlator.timer` (5 min after boot, then every 15 min; root, Nice=10, idle I/O) | `correlator` | same schedule, `python3 -I`, `nice -n 10 ionice -c 3`, no network |
| `scanwatch.service` (`/etc/scanwatch.nft`) | `scanwatch` | Host network namespace. Same set, same `PORTHIT` log line, same port allow-lists. Hooks prerouting (before Docker's DNAT) instead of input, so published ports are covered. |
| `opencanary-logrotate.timer` + Debian `logrotate.timer` for fakeshell | `logrotate` | Production's two configs, daily at 00:00 UTC. The OpenCanary rotation runs as uid 994. |
| `opencanary-alertd.service` (User=opencanary-alertd, UMask=0077) | `alertd` (profile `alerting`) | uid 990. Config at production's path and modes, held on a tmpfs. |
| `canary-reporter.timer` (*:0/15 + ≤60 s, 5 min after boot; disabled in production) | `canary-reporter` (profile `reporting`, off by default) | uid 997, same schedule and command line, `REPORTER_ARGS` passed through |
| `webtrap-cert.timer` (certbot 5.10.0 `renew` at 03:17/15:17 + ≤1 h; webroot `/var/lib/webtrap-acme`; ECDSA; short-lived IP certificate) + `/usr/local/sbin/webtrap-cert-deploy` | `webtrap-cert` (profile `letsencrypt`) | Same certbot version, schedule, webroot and key type; IP or domain via `.env`. Production's deploy hook (keep `.prev`, install as root:webtrap 0640, restart webtrap, restore the old certificate if it won't start) is split between the hook and webtrap's supervisor, because one container can't restart another. |
| `loki.service`, `alloy.service`, `grafana-server.service` | `loki`, `alloy`, `grafana` (profile `observability`) | Grafana on 127.0.0.1:3000 only. Alloy keeps positions on a volume and reads the host journal for `portscan` and `fakeshell-log`. |

## Network surface (as seen from the internet)

The decoy ports open are 21, 23, 80, 443, 1433, 2200, 2222, 3306, 3389, 5000,
6379, 8000, 8001, 8080, 8443, 8888 and 9418 on TCP, plus 69, 123 and 5060 on
UDP. As in production:

- OpenCanary's SSH canary on 2223 and telnet canary on 2323 are running but
  filtered (scanwatch drops them).
- SNMP (161/udp) is enabled in the conf but not running, because the scapy
  extra isn't installed.
- Every other port is silently dropped and logged once per source as
  `PORTHIT`.

## Deliberate differences

| Production | Release | Why |
|---|---|---|
| scanwatch drops port 22 unless the source is Google IAP (35.235.240.0/20) | Off by default. Set `SCANWATCH_ADMIN_SSH_CIDR` to enable it. | Admin-SSH policy is specific to each host, and enabling it blindly locks people out. |
| Let's Encrypt certificate for its own IP, always on | Opt-in `letsencrypt` profile. Until it's on, webtrap uses a self-signed RSA-2048 certificate (production's original bootstrap certificate was the same kind). | The release can't know your IP or domain, and Let's Encrypt is a third-party account. See CONFIGURATION.md. |
| Telegram alerting on; AbuseIPDB reporter installed but its timer disabled | Both opt-in profiles (`alerting`, `reporting`) | They need the installer's own bot and API key. |
| `opencanary-auto-update.timer` upgrades the venv daily, health-checks it and rolls back on failure | The image pins production's current frozen set. To update, rebuild after changing `requirements.txt`. | Images are immutable. A pip upgrade inside a running container would be lost on recreate, and the image couldn't be reproduced. |
| OpenCanary's twistd logs to syslog (`--syslog`) | twistd logs to stdout (`docker logs`) | There is no syslog socket in a container. Honeypot events still go to `/var/tmp/opencanary.log`, as in production. |
| `opencanary/wordlist.py` exists in production's site-packages | Not shipped | Dead code: nothing imports it, and `oc-wordlist-tail` does that job. |
| `dst_host` in opencanary.log is the VM's internal IP | It's the container's bridge IP | Docker networking. `src_host` (the attacker) is preserved. |
