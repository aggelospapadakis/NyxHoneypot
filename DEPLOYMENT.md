# Deploying safely

A honeypot is a machine you *invite* attackers to. This guide covers the
cloud firewall, the host, and your own admin access, so that the only
things attackers reach are the decoys. The examples use Google Cloud, which
the reference deployment runs on; the [principles](#checklist) apply to any
provider.

What the containers already do for you is listed under
[Built in](#built-in-hardening-nothing-to-configure). The rest of this page
is what **you** set up around them.

---

## Ports

### Decoys (must be reachable from the internet)

| Port | Proto | Service |
|---|---|---|
| 21 | TCP | OpenCanary FTP |
| 23 | TCP | fakeshell — interactive Telnet decoy |
| 69 | UDP | OpenCanary TFTP |
| 80 | TCP | webtrap HTTP (also answers Let's Encrypt challenges) |
| 123 | UDP | OpenCanary NTP |
| 443 | TCP | webtrap HTTPS |
| 1433 | TCP | OpenCanary MSSQL |
| 2200 | TCP | webtrap SSH-looking tarpit |
| 2222 | TCP | fakeshell — interactive SSH decoy |
| 3306 | TCP | OpenCanary MySQL |
| 3389 | TCP | OpenCanary RDP |
| 5000 | TCP | OpenCanary VNC |
| 5060 | UDP | OpenCanary SIP |
| 6379 | TCP | OpenCanary Redis |
| 8000, 8888 | TCP | webtrap HTTP |
| 8001 | TCP | OpenCanary banner |
| 8080 | TCP | OpenCanary HTTP proxy |
| 8443 | TCP | webtrap HTTPS |
| 9418 | TCP | OpenCanary git |

### Never open to the internet

| Port | What | How to reach it |
|---|---|---|
| 22 | the **real** SSH | Google Cloud IAP only (below) |
| 3000 | Grafana | already bound to 127.0.0.1; use an SSH tunnel |
| 3100, 12345 | Loki, Alloy | never published; internal Docker network only |

### Open the decoys only, or everything?

The host's own port-scan sensor (**scanwatch**) logs the first hit from
every source on *every* port, then silently drops anything that isn't a
decoy. It can only log what the cloud firewall lets through, so:

- **Recommended (what production does):** let *all* TCP/UDP through the
  cloud firewall to this VM. scanwatch then sees the full scan pattern and
  is the real filter, so non-decoy ports still appear "filtered" from
  outside. Port 22 then **must** be closed by two other rules: a higher-
  priority cloud deny rule plus `SCANWATCH_ADMIN_SSH_CIDR`, both shown below.
- **Simpler:** open only the decoy ports above. Everything works, but the
  `portscan` stream only sees hits on decoy ports.

> **Docker bypasses host firewalls such as ufw.** Ports published by
> containers are forwarded before ufw's rules see them. Don't rely on ufw to
> close a container port; use the cloud firewall. (scanwatch hooks in ahead
> of Docker for exactly this reason.)

### IPv6: scanwatch only covers IPv4

> **Warning:** scanwatch's firewall is IPv4-only. On a host with a public
> IPv6 address, none of its protection applies to IPv6 traffic:
> - non-decoy ports are **not** closed: anything else listening on the
>   host is reachable;
> - `SCANWATCH_ADMIN_SSH_CIDR` does **not** restrict the real SSH on 22;
> - port scans over IPv6 are **not** logged.

Check whether the host has a public IPv6 address:

```bash
ip -6 addr show scope global
```

No output means IPv4 only, and you're fine. Google Cloud VMs are IPv4-only
unless you created a dual-stack subnet; many other providers enable IPv6 by
default.

If there is a global address, the simplest fix is to turn IPv6 off on the
host. The honeypot doesn't need it:

```bash
printf 'net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n' \
  | sudo tee /etc/sysctl.d/99-honeypot-no-ipv6.conf
sudo sysctl --system
ip -6 addr show scope global     # should now print nothing
```

If you want to keep IPv6, make your cloud or provider firewall do the work
for IPv6 instead: allow only the decoy ports, and never 22.

---

## Google Cloud setup

Replace `PROJECT`, `REGION` (e.g. `europe-west1`), `ZONE` (e.g.
`europe-west1-b`) and `YOU@example.com`, and pick your own names. Run these
from a machine where `gcloud` is logged in to the right project.

### 1. A separate network

Don't put a honeypot on the same VPC as anything you care about. The
`default` network's `default-allow-internal` rule lets every VM on it reach
every other one, so a compromised honeypot could pivot.

```bash
gcloud compute networks create honeypot-net --subnet-mode=custom
gcloud compute networks subnets create honeypot-subnet \
  --network=honeypot-net --region=REGION --range=10.200.0.0/24
```

### 2. A static IP

You need one if you use `LETSENCRYPT_IP` or `BEACON_HOST`; otherwise the
address changes when the VM is stopped.

```bash
gcloud compute addresses create honeypot-ip --region=REGION
```

### 3. The VM: no service account, Shielded VM, OS Login

```bash
gcloud compute instances create honeypot \
  --zone=ZONE --machine-type=e2-medium \
  --image-family=debian-13 --image-project=debian-cloud \
  --network=honeypot-net --subnet=honeypot-subnet --address=honeypot-ip \
  --no-service-account --no-scopes \
  --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
  --metadata=enable-oslogin=TRUE \
  --tags=honeypot
```

- `--no-service-account --no-scopes` is the most important line. Any
  process on the VM can ask the metadata server for the VM's Google
  credentials. With no service account attached there is nothing to steal.
  Production runs this way.
- `e2-medium` (4 GB) fits the core stack plus the dashboard; `e2-small`
  (2 GB) fits the core stack only.
- OS Login ties SSH access to Google accounts and IAM roles instead of keys
  pasted into project metadata.

### 4. Firewall rules

```bash
# Real SSH: only from Google's IAP range (priority 800 beats the deny below)
gcloud compute firewall-rules create honeypot-allow-iap-ssh \
  --network=honeypot-net --direction=INGRESS --priority=800 --action=ALLOW \
  --rules=tcp:22 --source-ranges=35.235.240.0/20 --target-tags=honeypot

# ...and nobody else (priority 900 beats the allow-all below)
gcloud compute firewall-rules create honeypot-deny-public-ssh \
  --network=honeypot-net --direction=INGRESS --priority=900 --action=DENY \
  --rules=tcp:22 --source-ranges=0.0.0.0/0 --target-tags=honeypot

# Everything else, so scanwatch sees whole scans (it drops non-decoy ports itself)
gcloud compute firewall-rules create honeypot-allow-all \
  --network=honeypot-net --direction=INGRESS --priority=1000 --action=ALLOW \
  --rules=tcp,udp,icmp --source-ranges=0.0.0.0/0 --target-tags=honeypot
```

For the decoys-only option, replace the last rule's `--rules` with:

```bash
  --rules=tcp:21,tcp:23,tcp:80,tcp:443,tcp:1433,tcp:2200,tcp:2222,tcp:3306,tcp:3389,tcp:5000,tcp:6379,tcp:8000,tcp:8001,tcp:8080,tcp:8443,tcp:8888,tcp:9418,udp:69,udp:123,udp:5060
```

Always use `--target-tags=honeypot`. A rule without target tags applies to
**every** VM on the network.

If you use the `default` network instead of your own, also disable its
world-open SSH rule:
`gcloud compute firewall-rules update default-allow-ssh --disabled`.
This affects every VM on that network.

### 5. Admin access through IAP

IAP carries your SSH session over Google's network after checking your
Google identity, so port 22 never has to face the internet.

```bash
# once: let your account use IAP and log in as an admin
gcloud projects add-iam-policy-binding PROJECT \
  --member=user:YOU@example.com --role=roles/iap.tunnelResourceAccessor
gcloud projects add-iam-policy-binding PROJECT \
  --member=user:YOU@example.com --role=roles/compute.osAdminLogin

# every time
gcloud compute ssh honeypot --zone=ZONE --tunnel-through-iap

# Grafana (observability profile), then browse to http://localhost:3000
gcloud compute ssh honeypot --zone=ZONE --tunnel-through-iap -- -N -L 3000:127.0.0.1:3000
```

Once IAP login works, add the second lock in `.env` and apply it with
`docker compose up -d scanwatch`:

```bash
SCANWATCH_ADMIN_SSH_CIDR=35.235.240.0/20
```

---

## The real SSH (port 22)

Debian's cloud images already ship with the settings production runs:
`PasswordAuthentication no`, `KbdInteractiveAuthentication no` and
`PermitRootLogin no`. Check them on your host:

```bash
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
```

- **Keys only, never passwords.** A honeypot's own logs show how quickly
  password-guessing starts.
- Keep 22 for admins only, and only through IAP or a fixed admin range
  (above). The decoy SSH is 2222.
- Use a separate SSH key for this host; don't reuse your everyday key.

---

## The host

- **Automatic security updates.** Production has unattended-upgrades on
  (Debian cloud images enable it). Check with
  `systemctl is-enabled unattended-upgrades`. Also rebuild the images now
  and then to pick up updates inside the containers:
  `docker compose build --pull && docker compose up -d`.
- **Nothing else on this VM.** No real data, no credentials for other
  systems, no other services. Treat the VM as already compromised.
- **Don't add your user to the `docker` group.** Membership is root-
  equivalent; use `sudo docker`.
- **Persistent journal** (`/var/log/journal`, the Debian default) if you use
  the dashboard's `portscan` and `fakeshell-log` streams.
- Google's Ops Agent, if installed, listens on 20201/20202 on all
  interfaces. scanwatch drops both, but uninstall it if you don't use it.

---

## Secrets

- Telegram token, AbuseIPDB key and Grafana password live only in `.env`.
  `.env` is in `.gitignore`, and no image contains a secret (see
  QUICKSTART). Keep it `chmod 600`.
- Use a dedicated Telegram bot and a dedicated AbuseIPDB key per honeypot,
  so you can revoke one without touching anything else.
- Grafana stays on 127.0.0.1. Don't publish port 3000, and set
  `GRAFANA_ADMIN_PASSWORD` before the first start.

---

## Built-in hardening (nothing to configure)

Every service in `docker-compose.yml` mirrors the systemd hardening of the
reference deployment (details per service in PARITY.md):

| | |
|---|---|
| Users | Everything that handles attacker input or talks to the internet (OpenCanary, both fakeshells, webtrap, alertd, canary-reporter, oc-wordlist-tail) drops from root to its own unprivileged user before it runs. |
| Capabilities | Those services run with **no** capabilities: `cap_drop: ALL`, the bounding set emptied, `no-new-privileges`. The few root helpers keep only what they need: the correlator (file access, no network, as root in production), logrotate (file ownership, no network), scanwatch (`NET_ADMIN`, for its firewall), and webtrap's restart supervisor (file ownership + `KILL`). |
| Filesystem | Read-only root filesystem; writes only to its own volumes and a private /tmp. |
| Limits | Memory, CPU, process and open-file limits per service, matching production's unit files. |
| OpenCanary | Can't reach localhost, link-local or the cloud metadata server. Not attached to the network Loki and Grafana use. |
| webtrap | At most 20 concurrent connections per source IP. The webtrap user can't open any outbound connection, so attacker-supplied URLs can't be fetched. |
| oc-wordlist-tail, correlator, logrotate | No network at all. |
| Dashboard | Loki and Alloy are never published. Grafana listens on 127.0.0.1 only. Alloy can read logs but not change them. |
| Host | scanwatch silently drops every non-decoy port, and optionally restricts port 22. |

---

## Checklist

- [ ] Separate VPC (or at least a firewall `--target-tags` on every rule)
- [ ] VM created with **no service account**
- [ ] Port 22 reachable only via IAP / your admin range — cloud firewall **and** `SCANWATCH_ADMIN_SSH_CIDR`
- [ ] No public IPv6 address (`ip -6 addr show scope global` prints nothing), or IPv6 filtered by your provider's firewall
- [ ] SSH keys only, root login off (`sshd -T`)
- [ ] Decoy ports (or all ports) open in the cloud firewall, nothing else published
- [ ] Grafana reached only through a tunnel; admin password set before first start
- [ ] `.env` filled in only for the features you use, `chmod 600`
- [ ] Unattended upgrades on; images rebuilt periodically
- [ ] `canary-reporter/rules.toml` `sensor_name` changed before reporting for real
- [ ] You've read the *Legal* section in README.md
