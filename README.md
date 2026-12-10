# DevOpsExposure

[![CI](https://github.com/BegdeBekir/DevOpsExposure/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/DevOpsExposure/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find the build, container and orchestration services that hand out root, cluster admin or source code to anyone on the network — Docker Engine API, registries, Kubernetes API servers and kubelets, etcd, Consul, Nomad, Vault, Jenkins, GitLab, Prometheus, Grafana, Kibana, Portainer, Jupyter, Airflow, SonarQube, TeamCity and Nexus — with read-only requests.**

![DevOpsExposure — a real run](docs/demo.svg)

<sub>A real run, recorded for this README — where it ran is in the window title and under [Tested against](#tested-against).</sub>

Each service is recognised by an API answer only it gives (`/version` with `ApiVersion`, `Docker-Distribution-Api-Version`,
`PodList`, `etcdserver`, `X-Jenkins`, ...), so a generic web page on the same port is never mistaken for it. Plain HTTP
is tried first and HTTPS (certificate not verified) when the port speaks TLS.

| Service | Usual ports | Unauthenticated access means |
|---|---|---|
| Docker Engine API | 2375, 2376, 4243 | root on the host (privileged container) |
| Docker registry | 5000 | pull every image (secrets inside), often push |
| Kubernetes API | 6443, 8443, 8080 | namespaces / objects readable by `system:anonymous` |
| kubelet | 10250 / 10255 | exec in every pod on the node / pod specs and env values |
| etcd | 2379 | whole cluster state, Kubernetes Secrets in clear |
| Consul / Nomad | 8500 / 4646 | KV + service catalog, script checks / job submission = RCE |
| Vault | 8200 | not initialised = first caller gets the root token |
| Jenkins | 8080 | script console = RCE; job configs and logs |
| Jupyter / Airflow | 8888 / 8080 | run code / trigger DAGs, read connections |
| Portainer | 9000 | admin not created = first visitor owns every environment |
| Prometheus / Grafana / Kibana | 9090 / 3000 / 5601 | internal topology, dashboards, Elasticsearch data |
| GitLab / SonarQube / TeamCity / Nexus | 80/443, 9000, 8111, 8081 | sign-up, public projects, guest login, anonymous repositories |
| Argo CD / Rancher / AWX | 80/443, 8080, 8052 | anonymous application list (Argo CD), version for the CVE table |
| Gitea / Forgejo / Gogs | 3000 | open self-registration, repositories readable without login |
| Artifactory / Harbor | 8081/8082, 80/443 | anonymous repository list, public projects, Harbor self-registration |
| Rundeck / Kubernetes Dashboard | 4440, 8443/9090 | version; dashboard `--enable-skip-login` |

Versions of Jenkins, Grafana, Kibana, TeamCity and Nexus are checked against their worst CVEs (Jenkins
CVE-2024-23897, TeamCity CVE-2023-42793 / CVE-2024-27198, Grafana CVE-2021-43798, Kibana CVE-2019-7609, Nexus
CVE-2024-4956).

Everything is built in; no third-party package.

Step **41** of the pentest toolkit — see [the full list](#the-toolkit). How the tools fit together, and which steps of a pentest they deliberately leave to other tools: [Internal pentest usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/INTERNAL_PENTEST_USAGE.md) · [Wi-Fi usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WIFI_USAGE.md) · [Recon & web usage](https://github.com/BegdeBekir/PentestToolkit/blob/main/WEB_USAGE.md).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `docker-api-open` | critical | Docker Engine API without TLS client authentication |
| `kubernetes-anonymous-access` | critical | Kubernetes API lists namespaces anonymously |
| `kubernetes-anonymous-secrets` | critical | The API server's SelfSubjectRulesReview grants anonymous users secrets access |
| `argocd-anonymous` | high | Argo CD applications readable anonymously |
| `k8s-dashboard-skip-login` | high | Kubernetes Dashboard login can be skipped |
| `gitea-open-registration` | medium | Gitea / Forgejo self-registration open |
| `harbor-self-registration` | medium | Harbor self-registration enabled |
| `artifactory-anonymous` | medium | Artifactory repositories listed anonymously |
| `gitea-public-repos` | low | Gitea repositories readable without login |
| `harbor-public-projects` | low | Harbor public projects pullable anonymously |
| `kubelet-anonymous` | critical | Kubelet API (10250) without authentication |
| `etcd-open` | critical | etcd v3 API without client authentication |
| `nomad-no-acl` | critical | Nomad jobs readable / submittable without a token |
| `consul-script-checks` | critical | Consul script checks enabled with no ACLs |
| `vault-uninitialized` | critical | Vault waiting to be initialised |
| `jenkins-script-console` | critical | Jenkins /script open to anonymous users |
| `jupyter-no-auth` | critical | Jupyter server without token / password |
| `airflow-no-auth` | critical | Airflow REST API without authentication |
| `portainer-uninitialized` | critical | Portainer admin account not created |
| `docker-registry-open` | high | Registry catalog readable without credentials |
| `kubelet-read-only` | high | Kubelet read-only port (10255) |
| `consul-no-acl` | high | Consul API without ACLs |
| `kibana-no-auth` | high | Kibana without a login |
| `prometheus-admin-api` | high | Prometheus --web.enable-admin-api |
| `*-cve-*` | per CVE | Version in a known CVE's range |
| `jenkins-anonymous-read / jenkins-signup` | medium | Anonymous read, self-registration |
| `prometheus-open` | medium | Prometheus API (targets, labels) without authentication |
| `grafana-anonymous` | medium | Grafana anonymous dashboards |
| `gitlab-signup / teamcity-guest / sonarqube-anonymous` | medium | Open sign-up, guest login, anonymous projects |
| `vault-no-tls` | medium | Vault over plain HTTP |
| `*-eol` | medium | End-of-life release |
| `gitlab-public-projects / nexus-anonymous` | low | Public projects / anonymous repositories |

## How it works

* For each port the probes usual for it run first (2375 → Docker, 6443 → Kubernetes, ...); a port no probe claims
  gets every probe, and `--all-probes` forces that everywhere. The first probe that recognises the service wins.
* Responses are cached per target, so probes sharing a path cost one request.
* Requests: `GET` only, except one etcd `POST /v3/kv/range` with `count_only: true` (a key count, no values).
* A kubelet is told from an API server by `/pods`; the read-only kubelet port is plain HTTP, the full API is TLS.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/DevOpsExposure
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/DevOpsExposure/releases/latest) and `pip install` it. Without installing: `python -m devopsexposure …` from a checkout.

## Usage

```bash
# a server subnet
devopsexposure 10.0.20.0/24

# ports from a port scan
devopsexposure --from scan.json -o devops.json

# web ports, every probe
devopsexposure 10.0.20.15 -p 80,443,8080 --all-probes

# only the cluster services
devopsexposure 10.0.30.0/24 --only kubernetes,kubelet,etcd,docker
```

Example output (from the [test lab](#tested-against)):

```text
HOST        PORT   SERVICE              VERSION    ACCESS                        DETAIL
----------  -----  -------------------  ---------  ----------------------------  --------------------------------------------
10.77.0.21  2375   Docker Engine API    20.10.7    none                          14 containers, 37 images, Ubuntu 20.04.6 LTS
10.77.0.21  2379   etcd                 3.4.13     none                          1843 keys
10.77.0.21  3000   Grafana              8.2.6      anonymous                     2 dashboards
10.77.0.21  4646   Nomad                1.1.2      none                          2 jobs
10.77.0.21  5000   Docker registry                 none                          4 repositories
10.77.0.21  5601   Kibana               6.5.4      none                          name kibana-01
10.77.0.21  6443   Kubernetes API       v1.21.14   anonymous (reads namespaces)  4 namespaces
10.77.0.21  8080   Jenkins              2.303.1    read, script console          2 jobs
10.77.0.21  8081   Nexus Repository     3.29.0     anonymous                     2 repositories
10.77.0.21  8111   TeamCity             2023.05.2  guest
10.77.0.21  8200   Vault                1.8.4      token                         NOT initialized, sealed
10.77.0.21  8500   Consul               1.9.3      none                          dc dc1, node consul-01
10.77.0.21  8888   Jupyter              1.13.5     none                          1 kernels, 0 sessions
10.77.0.21  9000   Portainer            2.9.0      admin not created
10.77.0.21  9090   Prometheus           2.26.0     none                          3 targets, admin API
10.77.0.21  10250  kubelet                         anonymous                     2 pods
10.77.0.21  10255  kubelet (read-only)             anonymous                     2 pods

SEVERITY  TARGET            FINDING
--------  ----------------  --------------------------------------------------------------------------------------------------------------
CRITICAL  10.77.0.21:2375   Docker Engine API without authentication
CRITICAL  10.77.0.21:2379   etcd without client authentication
CRITICAL  10.77.0.21:4646   Nomad API without ACLs
CRITICAL  10.77.0.21:5601   Kibana 6.5.4: Timelion prototype pollution: remote code execution (CVE-2019-7609)
CRITICAL  10.77.0.21:6443   Kubernetes API readable anonymously
CRITICAL  10.77.0.21:8080   Jenkins script console open to anonymous users
CRITICAL  10.77.0.21:8080   Jenkins 2.303.1: CLI args4j '@file' expansion: unauthenticated arbitrary file read (leads to RCE) (CVE-2024-2…
CRITICAL  10.77.0.21:8111   TeamCity 2023.05.2: Authentication bypass (/RPC2 token creation): unauthenticated RCE (CVE-2023-42793)
CRITICAL  10.77.0.21:8111   TeamCity 2023.05.2: Alternative-path authentication bypass: unauthenticated admin, RCE (CVE-2024-27198)
CRITICAL  10.77.0.21:8200   Vault not initialised
CRITICAL  10.77.0.21:8500   Consul remote script checks enabled without ACLs
CRITICAL  10.77.0.21:8888   Jupyter server without a token or password
CRITICAL  10.77.0.21:9000   Portainer administrator not created
CRITICAL  10.77.0.21:10250  Kubelet API without authentication
HIGH      10.77.0.21:3000   Grafana 8.2.6: Plugin path traversal: unauthenticated file read (CVE-2021-43798)
HIGH      10.77.0.21:5000   Docker registry without authentication
HIGH      10.77.0.21:5601   Kibana without authentication
HIGH      10.77.0.21:8081   Nexus Repository 3.29.0: Path traversal: unauthenticated arbitrary file read (CVE-2024-4956)
HIGH      10.77.0.21:8500   Consul API without ACLs
HIGH      10.77.0.21:9090   Prometheus admin API enabled
HIGH      10.77.0.21:10255  Kubelet read-only port without authentication
MEDIUM    10.77.0.21:3000   Grafana anonymous access
MEDIUM    10.77.0.21:5601   End-of-life Kibana 6.5.4
MEDIUM    10.77.0.21:8080   Jenkins readable anonymously
MEDIUM    10.77.0.21:8111   TeamCity guest login enabled
MEDIUM    10.77.0.21:8200   Vault API over plain HTTP
MEDIUM    10.77.0.21:9090   Prometheus API without authentication
LOW       10.77.0.21:8081   Nexus anonymous access
```

### Tool options

| Option | Meaning |
|---|---|
| `-p, --ports` | ports for targets without one (default: every service's usual port, not 80/443) |
| `--only` | only these probes: docker, registry, kubelet, kubernetes, etcd, consul, nomad, vault, jenkins, gitlab, prometheus, grafana, kibana, portainer, jupyter, airflow, sonarqube, teamcity, nexus |
| `--all-probes` | try every probe on every port |
| `--connect-timeout` | TCP connect timeout (default 2) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.20.0/24 -o scan.json
devopsexposure --from scan.json -o devops.json
dbexposure --from scan.json              # the data stores behind them
webinventory --from scan.json            # everything else on HTTP
```

## Safety

GET requests to status / listing endpoints, plus one etcd range request with count_only (it returns a number, never a key or value). No container, job, pod, kernel or user is created; no secret, key value or artifact is downloaded; no login is attempted.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against a stub on fs2 serving all nineteen services in their exposed state (Kubernetes API and kubelet over TLS), and in the test suite against hardened variants (registry auth, RBAC-locked API, kubelet webhook auth, secured Jenkins, initialised Vault, patched Nexus). Real nginx, Tomcat, httpd and the legacy host's web ports produced no false positives with --all-probes.

## The toolkit

One tool per step of a penetration test — internal network and Active Directory, Wi-Fi and BLE, external recon and web applications. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation. Workflow guides and the hub: [BegdeBekir/PentestToolkit](https://github.com/BegdeBekir/PentestToolkit).

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 3 | [SegmentCheck](https://github.com/BegdeBekir/SegmentCheck) | Does the network segmentation hold from where you stand? Zone-by-zone reachability evidence — open, reset, dropped or router-rejected per port, with sampling for large ranges, allowed flows and opt-in egress checks |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints with Extended Protection verified, SQL Server |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis (incl. TLS and Sentinel) / MongoDB / Neo4j / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |
| 41 | **DevOpsExposure** | DevOps exposure: open Docker API and registries, anonymous Kubernetes API / kubelet / etcd, Consul, Nomad, Vault, Jenkins, Jupyter, Portainer and more |
| 42 | [MiddlewareExposure](https://github.com/BegdeBekir/MiddlewareExposure) | Middleware exposure: Tomcat manager and AJP (Ghostcat), JBoss invokers, WebLogic T3, Actuator / Jolokia, RMI, ActiveMQ, Kafka, MQTT, ZooKeeper, Solr, YARN, Spark, Flink |
| 43 | [WebInventory](https://github.com/BegdeBekir/WebInventory) | Web inventory: status, title, server, technology, auth and favicon hash for every web port, plus versions / CVEs, NTLM name leak, WebDAV, TRACE, listings and .git / .env / server-status leaks |
| 44 | [PanelHunter](https://github.com/BegdeBekir/PanelHunter) | Find management and admin web interfaces — BMCs, hypervisors, firewalls, network and storage devices, database admin tools, app-server managers, monitoring and remote-admin consoles — with version, login type, open and clear-text logins and known critical versions |
| 45 | [DefaultLogin](https://github.com/BegdeBekir/DefaultLogin) | Opt-in check of documented vendor default credentials — Tomcat Manager, Jenkins, Grafana, Zabbix, SonarQube, Nexus, RabbitMQ, ActiveMQ, Elasticsearch, BMCs over Redfish, MySQL, PostgreSQL, SQL Server, Redis, FTP and Telnet devices — with hard caps on attempts |
| 46 | [ACLAudit](https://github.com/BegdeBekir/ACLAudit) | Active Directory ACL attack paths — DCSync rights, control of the domain, AdminSDHolder, tier-0 groups / users / DCs, writable GPOs and gPLink, broad groups with control, non-admin owners and gMSA readers — marking the ones the audit account can use now |
| 47 | [TrustAudit](https://github.com/BegdeBekir/TrustAudit) | Active Directory trusts and what crosses them — SID filtering, SID history over forest trusts, TGT delegation, selective authentication, RC4 trust keys, stale trusts, foreign principals in admin groups and SID-history backdoors |
| 48 | [Pre2kAudit](https://github.com/BegdeBekir/Pre2kAudit) | Pre-Windows 2000 computer accounts whose password is their own name, computers still flagged PASSWD_NOTREQD, and the Pre-Windows 2000 Compatible Access group — with optional one-shot Kerberos verification |
| 49 | [DCVulnCheck](https://github.com/BegdeBekir/DCVulnCheck) | Domain controller weaknesses in one pass — noPac, BadSuccessor, end-of-life DCs, RODC credential caching, fake or leftover DCs, and the security policy that really applies to the DCs (ZeroLogon exemptions, NTLMv1, LM hashes, anonymous access, dangerous user rights) |
| 50 | [ADIDNSAudit](https://github.com/BegdeBekir/ADIDNSAudit) | Active Directory-integrated DNS as an attack surface — non-secure dynamic updates, who may add records (wildcard / WPAD spoofing over LDAP), existing wildcard and WPAD records and their owners, records ordinary accounts can repoint, DnsUpdateProxy and zone permissions |
| 51 | [SCCMAudit](https://github.com/BegdeBekir/SCCMAudit) | Configuration Manager (SCCM / MECM) attack surface — AD publication and who can write it, management point version and CVE-2024-43468, anonymous distribution points, the AdminService relay target, PXE, SMB signing on site systems and SCCM accounts that are domain admins |
| 52 | [UserEnum](https://github.com/BegdeBekir/UserEnum) | What a domain controller reveals about its accounts to someone without credentials — SAMR null sessions, LSA RID cycling, anonymous LDAP, the password / lockout policy, quiet name checks with CLDAP pings, and AS-REP roastable accounts — plus a clean user list for the next tool |
| 53 | [SMBVulnCheck](https://github.com/BegdeBekir/SMBVulnCheck) | The well-known unauthenticated SMB server bugs — MS17-010, a DoublePulsar implant already in place, SMBGhost / SMBleed exposure and vulnerable or unsupported Samba releases — tested the read-only way |
| 54 | [ExchangeAudit](https://github.com/BegdeBekir/ExchangeAudit) | On-premises Exchange from the inside, without credentials — the exact build, end of support, the ProxyLogon / ProxyShell / ProxyNotShell fix level, Extended Protection, Basic authentication left on and what Exchange leaks |
| 55 | [L2Audit](https://github.com/BegdeBekir/L2Audit) | What the switch port gives away, by listening only — DTP trunk negotiation (VLAN hopping), voice VLANs, VTP, spanning-tree root priority, HSRP / VRRP / GLBP without real authentication, OSPF / EIGRP / RIP open to route injection, and CDP / LLDP device disclosure |
| 56 | [VirtAudit](https://github.com/BegdeBekir/VirtAudit) | The hypervisor layer without credentials — exact ESXi / vCenter builds from the vSphere API, end of support, OpenSLP (ESXiArgs), the vCenter DCERPC overflow, the 'ESX Admins' bypass, ESXi services that should be off, and Proxmox VE, Hyper-V, XenServer and Nutanix |
| 57 | [BackupExposure](https://github.com/BegdeBekir/BackupExposure) | The backup infrastructure as the user network sees it, without credentials — rsync modules anyone can download, Veeam service ports, NDMP agents, backup consoles with known pre-auth bugs and agent / media-server ports |
| 58 | [StorageAudit](https://github.com/BegdeBekir/StorageAudit) | Storage reachable from a normal host, without credentials — iSCSI targets that accept logins without CHAP (whole disks, often VM datastores), targets protected only by an initiator name, AFP servers with guest or clear-text logins, and NAS management interfaces with what they leak |
| 59 | [CameraAudit](https://github.com/BegdeBekir/CameraAudit) | IP cameras, NVRs and DVRs on the internal network, without credentials — RTSP streams and snapshots anyone can view, ONVIF with authentication off (user list readable), Basic auth on RTSP, XiongMai DVRIP, old Hikvision firmware |
| 60 | [ICSAudit](https://github.com/BegdeBekir/ICSAudit) | PLCs, RTUs and building-automation controllers reachable from the IT network, identified read-only — Modbus, Siemens S7, EtherNet/IP, BACnet, Omron FINS, IEC 104, DNP3, Niagara Fox |
| 61 | [HostConfigAudit](https://github.com/BegdeBekir/HostConfigAudit) | Credentialed Windows host review over SMB — LSA protection, WDigest, NTLMv1, LLMNR, SMB1 / signing, UAC, RDP NLA, auto-logon password, unquoted service paths, local admins |
| 62 | [LinuxAudit](https://github.com/BegdeBekir/LinuxAudit) | Credentialed, read-only Linux review over SSH — sudo rules, SUID / capabilities, root-equivalent groups, shadow / passwd permissions, cron, NFS, sshd, EOL distribution, pending updates |
| 63 | [HybridIdentityAudit](https://github.com/BegdeBekir/HybridIdentityAudit) | On-premises side of hybrid AD / Microsoft Entra ID — Entra Connect sync accounts and DCSync, Seamless SSO key age, cloud Kerberos trust, AD FS, hybrid-join tenant |
| 64 | [ConfigAudit](https://github.com/BegdeBekir/ConfigAudit) | Offline review of switch, router and firewall configurations — Cisco IOS / NX-OS / ASA, Junos, FortiGate, PAN-OS, MikroTik, ProCurve |
| 65 | [CleartextSniff](https://github.com/BegdeBekir/CleartextSniff) | Credentials and sessions that cross the network in clear text — FTP, Telnet, HTTP Basic and login forms, POP3, IMAP, SMTP AUTH, LDAP simple binds, SNMP communities, TFTP — from a live capture or a pcap, passively |
| 66 | [WiFiSurvey](https://github.com/BegdeBekir/WiFiSurvey) | Every wireless network in range — band, channel, width, 802.11a/b/g/n/ac/ax/be generation, security, PMF, WPS, roaming, vendor, clients |
| 67 | [WiFiCrypto](https://github.com/BegdeBekir/WiFiCrypto) | Wireless encryption judged from beacons — WEP, open, WPA1 / TKIP, WPA2-PSK, PMF off / optional, WPA3 transition mode, SAE without H2E, OWE |
| 68 | [WPSAudit](https://github.com/BegdeBekir/WPSAudit) | Wi-Fi Protected Setup as announced — PIN methods open to brute force / Pixie-Dust, WPS 1.0, unconfigured devices, open push-button windows, device disclosure |
| 69 | [EnterpriseWiFiAudit](https://github.com/BegdeBekir/EnterpriseWiFiAudit) | WPA2/WPA3-Enterprise (802.1X) — cleartext outer identities, EAP-MD5 / LEAP, the RADIUS certificate (self-signed, default, expired, weak, public CA), legacy TLS; optional RADIUS probe |
| 70 | [RogueAPDetect](https://github.com/BegdeBekir/RogueAPDetect) | Rogue access points — evil twins of corporate SSIDs, unknown BSSIDs / vendors against an allowlist, look-alike names, karma / MANA devices, hotspots, ad-hoc networks |
| 71 | [ClientProbeAudit](https://github.com/BegdeBekir/ClientProbeAudit) | What wireless clients give away — remembered networks, probes for open networks (karma / evil-twin bait), hidden SSIDs revealed, real MAC addresses, clients on open / WEP networks |
| 72 | [WiFiAttackDetect](https://github.com/BegdeBekir/WiFiAttackDetect) | Passive wireless intrusion detection — deauthentication floods, spoofed deauth on PMF networks, auth / association floods, beacon floods, cloned BSSIDs, karma, channel-switch abuse |
| 73 | [WLANProfileAudit](https://github.com/BegdeBekir/WLANProfileAudit) | Client Wi-Fi profile review — Windows netsh XML, NetworkManager, wpa_supplicant, Apple mobileconfig: 802.1X server validation, weak EAP, open auto-join, WEP / TKIP, hidden networks, keys in clear text |
| 74 | [WiFiPolicy](https://github.com/BegdeBekir/WiFiPolicy) | Checks the wireless networks in the air against your Wi-Fi policy — allowed security per SSID, PMF, bands, hidden, WPS, allowed access points, forbidden names |
| 75 | [WiFiBaseline](https://github.com/BegdeBekir/WiFiBaseline) | Saves a baseline of the access points in range and reports what changed since — new APs announcing your SSIDs, new / vanished networks, weaker security, WPS switched on, renamed BSSIDs |
| 76 | [WiFiMap](https://github.com/BegdeBekir/WiFiMap) | Joins captures from several locations into one map — where each access point is heard and how strongly: leakage outside the premises, coverage gaps, APs heard only outside |
| 77 | [WiFiTimeline](https://github.com/BegdeBekir/WiFiTimeline) | Time-ordered events from a wireless capture — APs appearing / going silent, SSID / security / channel changes, client auth, association, roaming, deauthentication reasons, handshake starts |
| 78 | [NACAudit](https://github.com/BegdeBekir/NACAudit) | Wired port access control — no 802.1X, network access before authentication (fail-open), weak EAP methods, no MACsec |
| 79 | [VoIPAudit](https://github.com/BegdeBekir/VoIPAudit) | VoIP / SIP — clear-text SIP, registration without authentication, readable IP-phone provisioning files with passwords, unencrypted RTP |
| 80 | [GuestNetAudit](https://github.com/BegdeBekir/GuestNetAudit) | Guest / visitor network separation — client isolation, internal hosts reachable, gateway management, internal DNS, captive portal bypass |
| 81 | [BLEAudit](https://github.com/BegdeBekir/BLEAudit) | Passive Bluetooth Low Energy inventory — factory-named modules, DFU mode, locks / medical / building devices, trackable fixed addresses, trackers, Eddystone URLs, HID devices |
| 82 | [SubdomainHunt](https://github.com/BegdeBekir/SubdomainHunt) | Subdomain discovery without API keys — certificate transparency, web archives, passive DNS, zone transfer, NSEC walking, brute force and permutations, wildcard-aware, with a web probe |
| 83 | [TakeoverCheck](https://github.com/BegdeBekir/TakeoverCheck) | Subdomain takeover — dangling CNAMEs to 50+ cloud / SaaS services, CNAMEs and name servers on unregistered domains, NS delegations nobody serves, dangling MX, SPF includes of unregistered domains |
| 84 | [AssetDiscovery](https://github.com/BegdeBekir/AssetDiscovery) | Organisation footprint — ASNs and announced prefixes, who hosts every address (own range, AWS, Azure, Google, Cloudflare…), related domains from certificates, reverse DNS of own ranges |
| 85 | [URLHarvest](https://github.com/BegdeBekir/URLHarvest) | Every URL the internet remembers for a domain (Wayback, Common Crawl, OTX, urlscan) — secrets in URLs, archived backups and dumps, API versions, admin paths, parameters by vulnerability class |
| 86 | [CloudBucketHunt](https://github.com/BegdeBekir/CloudBucketHunt) | Storage buckets of an organisation on AWS S3, Google Cloud Storage and Azure Blob — which exist, which list publicly, what sensitive objects they expose; opt-in write test |
| 87 | [CodeLeakHunt](https://github.com/BegdeBekir/CodeLeakHunt) | An organisation's secrets in public GitHub code — code search for its domains and internal host names with credential keywords, secret patterns in the matches (masked), its public repositories |
| 88 | [WebPosture](https://github.com/BegdeBekir/WebPosture) | Security posture of many web sites at once — HTTPS / HSTS, certificate and legacy TLS, security headers, cookie flags, CORS, HTTP methods, Host-header injection, verbose errors, version disclosure — one graded row per site |
| 89 | [ContentHunter](https://github.com/BegdeBekir/ContentHunter) | Web content discovery and client-side analysis — crawl, JavaScript endpoints / secrets / internal hosts / source maps, 90 high-value files with soft-404 calibration (.git, .env, dumps, backups, actuator, debug pages, listings) |
| 90 | [APIAuthz](https://github.com/BegdeBekir/APIAuthz) | REST API authorisation tests — unauthenticated access, BOLA / IDOR across users, admin functions for ordinary users, JWT alg none / unverified signatures, sensitive response fields, SQL errors; read-only unless asked |
| 91 | [FindingsCorrelate](https://github.com/BegdeBekir/FindingsCorrelate) | Joins the toolkit's JSON reports — deduplicates, scores every host and finds attack chains that need several findings together (NTLM relay, ESC8, unconstrained delegation + coercion, credential reuse …) |
| 92 | [PentestRunner](https://github.com/BegdeBekir/PentestRunner) | Runs the whole toolkit in pentest order with one command — discovery, every network / AD tool, credentialed host reviews, listeners, Wi-Fi, BLE, offline files, guest, external recon and web — then correlates the results |

## License

MIT — see [LICENSE](LICENSE).
