# CampusShield: Next-Generation Smart Campus Firewall

CampusShield is a Layer-7 campus firewall that identifies and blocks social media and video streaming **without decrypting traffic**. It reads the website name (Server Name Indication, SNI) from the TLS handshake, which stays visible even in TLS 1.3, and blocks the connection if the name is on the block list stored in the database.

Final Year Project, BS Computer Science, Bahria University Islamabad.

## How it works

```
Student device ──> CampusShield gateway ──> Internet
                     │
                     ├─ Stage 1  Gateway: all client traffic passes through here
                     ├─ Stage 2  Policy database; later, login and schedule: who is the user?
                     ├─ Stage 3  Deep Packet Inspection: read the SNI, compare with the block list, block
                     ├─ Stage 4  AI classifier: detect VPN / tunnel traffic with no SNI
                     └─ Stage 5  Action & reporting: role-based decisions, Flutter dashboard
```

A request from the client arrives on the LAN card, iptables passes it to Suricata (NFQUEUE), Suricata reads the SNI from the TLS Client Hello and drops the connection if the name is on the block list. Any other connection is translated (NAT) and sent to the internet. Every block is logged in `/var/log/suricata/eve.json`.

Policy: students are blocked from social media and video streaming for the whole day, faculty are allowed, and anyone who is not logged in as a student or faculty member is treated as a guest and blocked. Academic and other websites are always allowed.

## Status

| Stage | Module | Status |
|---|---|---|
| 1 | Gateway (IP forwarding, NAT, stateful rules, start at boot) | Done |
| 1 | Flow aggregation (5-tuple flow records) | Done |
| 2 | PostgreSQL policy database (domain categories, policies per role) | Done |
| 2 | Captive portal and schedule matcher | Planned (FYP-2) |
| 3 | SNI extraction and categorisation | Done |
| 3 | SNI-based blocking (Suricata IPS mode, 39 domains, rules from the database) | Done |
| 4 | Machine-learning flow classifier | Planned (FYP-2) |
| 5 | Role-based actions, reporting and Flutter dashboard | Planned (FYP-2) |

## Repository structure

| Path | Contents |
|---|---|
| `gateway/setup-gateway.sh` | Turns the Ubuntu VM into the campus gateway (`start`, `stop`, `status`) |
| `gateway/campusshield.service` | Boot service: starts the gateway and blocking after every reboot |
| `stage1-packet-capture/flow_aggregator.py` | Extracts flow records (packets, bytes, duration) from Suricata |
| `stage2-identity-matcher/` | Docker Compose file and database schema / starting data |
| `stage3-dpi-sni/sni_extractor.py` | Extracts the SNI of every TLS connection and assigns a category |
| `stage3-dpi-sni/generate_block_rules.py` | Builds Suricata block rules from the database |
| `stage3-dpi-sni/blocking.sh` | Controls blocking (`enable`, `disable`, `pause`, `resume`, `status`) |
| `tests/demo.sh` | Demo and verification commands on the gateway (`status`, `record`, `stop`, `sni`, `blocked`, `flows`, `live`) |
| `tests/live_view.py` | Live view of blocks: one line per website with the number of connections |
| `tests/compare_flows.py` | Compares packet counts per connection: Wireshark recording vs CampusShield flow records |
| `tests/site_test.sh` | Automated website test on the client: 26 sites that must be blocked, 20 that must open |
| `tests/latency_test.sh` | Measures the delay added by blocking on allowed websites (`on`, `off`, `compare`) |
| `tests/ip_vs_sni.sh` | IP blocklist compared with SNI blocking, on the gateway (`collect`, `block`, `unblock`, `compare`) |
| `tests/ip_test.sh` | Client side of the IP vs SNI test: opens each website through every IP address |
| `config/suricata/suricata.yaml` | Suricata configuration used by the gateway |
| `docs/` | Setup guides and project documents |

Every script contains comments that explain what each part does and why.

## Lab setup

| Machine | Role | Address |
|---|---|---|
| Ubuntu 24.04 VM | CampusShield gateway | LAN `192.168.74.10` (ens160), WAN via VMware NAT (ens33) |
| Kali Linux VM | Campus client used for testing | `192.168.74.20`, gateway `192.168.74.10` |

Tools: Suricata 7.0.3, PostgreSQL 16 (Docker), Python 3, iptables, VMware Workstation, Wireshark.

## Quick start (on the gateway)

```bash
# 1. Database
cd stage2-identity-matcher
cp .env.example .env            # set a password in .env
docker compose up -d
cd ..

# 2. Gateway and blocking
sudo ./gateway/setup-gateway.sh start
sudo ./stage3-dpi-sni/blocking.sh enable
sudo ./stage3-dpi-sni/blocking.sh status

# 3. Start automatically after every reboot
sudo cp gateway/campusshield.service /etc/systemd/system/
sudo systemctl enable --now campusshield
```

## Testing

On the client (Kali):

```bash
curl -m 10 -sI https://www.facebook.com  && echo ALLOW || echo BLOCK   # BLOCK
curl -m 10 -sI https://www.bahria.edu.pk && echo ALLOW || echo BLOCK   # ALLOW
bash site_test.sh                                                     # full website test
```

On the gateway (Ubuntu):

```bash
sudo ./tests/demo.sh live       # each block as it happens
sudo ./tests/demo.sh blocked    # list of blocked connections
```

## Results (lab)

| Test | Result |
|---|---|
| Website test (`site_test.sh`) | 46 of 46 correct: 26 blocked, 20 opened |
| IP blocklist vs SNI (`ip_vs_sni.sh`, `ip_test.sh`) | IP blocklist bypassed through 3 of 13 addresses; SNI blocking bypassed through 0 of 12 |
| Latency (`latency_test.sh`) | Delay added by blocking smaller than normal internet variation |
| Independent check (Wireshark) | Blocked websites seen on the LAN card, never on the WAN card |

## Author

Husna Rahman, supervised by Mr. Ihtisham Ullah.
