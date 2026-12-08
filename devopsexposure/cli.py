"""DevOpsExposure — build, container and orchestration services that answer without authentication: Docker Engine API,
Docker registries, Kubernetes API server and kubelets, etcd, Consul, Nomad, Vault, Jenkins, GitLab, Prometheus,
Grafana, Kibana, Portainer, Jupyter, Airflow, SonarQube, TeamCity and Nexus. Read-only GET requests (plus one etcd
count-only range query); nothing is created, started or changed."""
from __future__ import annotations

import base64
import functools
import http.client
import json
import re
import socket
import ssl

from . import __version__
from . import _core as core
from . import _eol as eol

CONNECT_TIMEOUT = [2.0]


# -- HTTP with TLS fallback and a per-target cache ---------------------------------------
def is_ip(h: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in h else socket.AF_INET, h)
        return True
    except OSError:
        return False


def http_req(host, port, path, timeout, tls=False, method="GET", body=None, headers=None):
    try:
        raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
        raw.settimeout(timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=None if is_ip(host) else host)
        c = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(host, port, timeout=timeout)
        c.sock = raw
        h = {"Connection": "close", "User-Agent": "devopsexposure/" + __version__, "Accept": "application/json, */*"}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read(2 << 20).decode("utf-8", "replace")
        c.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None


class Web:
    """One target's HTTP view: plain HTTP first, HTTPS when plain fails; responses cached by (method, path)."""

    def __init__(self, host, port, timeout):
        self.host, self.port, self.timeout = host, port, timeout
        self.tls = None
        self.cache: dict = {}

    def req(self, path, method="GET", body=None, headers=None):
        key = (method, path, body)
        if key in self.cache:
            return self.cache[key]
        if self.tls is None:
            r = http_req(self.host, self.port, path, self.timeout, False, method, body, headers)
            if r is not None and not (r[0] == 400 and ("https" in r[2].lower() or "tls" in r[2].lower())):
                self.tls = False
            else:
                r2 = http_req(self.host, self.port, path, self.timeout, True, method, body, headers)
                self.tls = r2 is not None
                r = r2 if r2 is not None else r
        else:
            r = http_req(self.host, self.port, path, self.timeout, self.tls, method, body, headers)
        self.cache[key] = r
        return r

    def json(self, path, method="GET", body=None, headers=None, ok=(200,)):
        r = self.req(path, method, body, headers)
        if not r or r[0] not in ok:
            return None
        try:
            return json.loads(r[2])
        except ValueError:
            return None

    def status(self, path):
        r = self.req(path)
        return r[0] if r else None

    @property
    def scheme(self):
        return "https" if self.tls else "http"


class Out:
    def __init__(self, w: Web, service: str):
        self.w = w
        self.row = {"host": w.host, "port": w.port, "service": service, "version": "", "access": "", "detail": ""}
        self.findings: list[core.Finding] = []

    def add(self, check, sev, title, detail, ev, fix):
        self.findings.append(core.Finding(self.w.host, self.w.port, check, title, sev, detail, ev, fix))

    def versions(self, product, version, prefix, fix):
        a = eol.assess(product, version)
        if not a:
            return
        for v in a.vulns:
            sev = v.severity if not v.note else {"critical": "high", "high": "medium", "medium": "low"}.get(v.severity, v.severity)
            self.add(prefix + "-" + v.cve.lower(), sev, "%s %s: %s (%s)" % (product, version, v.title, v.cve), "%s:%d runs %s %s.%s" % (
                self.w.host, self.w.port, product, version,
                " Condition (not verified remotely, severity lowered one level): " + v.note + "." if v.note else ""),
                {"cve": v.cve, "version": version}, fix)
        if a.status == "end-of-life":
            self.add(prefix + "-eol", "medium", "End-of-life %s %s" % (product, version), a.reason + ".", {"version": version}, fix)

    def done(self):
        self.row["detail"] = self.row["detail"][:200]
        return [self.row], self.findings


def where(w: Web) -> str:
    return "%s:%d" % (w.host, w.port)


# -- probes: each returns an Out when the service is recognised, else None ------------------
def p_docker(w: Web, args):
    v = w.json("/version")
    if not (isinstance(v, dict) and "ApiVersion" in v and "Version" in v):
        return None
    o = Out(w, "Docker Engine API")
    o.row.update(version=v.get("Version", ""), access="none")
    info = w.json("/info") or {}
    o.row["detail"] = "%s containers, %s images, %s" % (info.get("Containers", "?"), info.get("Images", "?"),
                                                       info.get("OperatingSystem") or v.get("Os", ""))
    o.add("docker-api-open", "critical", "Docker Engine API without authentication", "%s answers the Docker API over %s without "
          "client certificates (Docker %s on %s, %s containers). Anyone can start a privileged container that mounts the host's "
          "root file system: root on the host." % (where(w), w.scheme, v.get("Version"), info.get("Name") or v.get("KernelVersion", "?"),
                                                    info.get("Containers", "?")),
          {"version": v.get("Version"), "api": v.get("ApiVersion"), "os": info.get("OperatingSystem"), "name": info.get("Name"),
           "containers": info.get("Containers"), "images": info.get("Images")},
          "Remove -H tcp://0.0.0.0:2375; use the Unix socket or 2376 with TLS client certificates (tlsverify).")
    return o


def p_registry(w: Web, args):
    r = w.req("/v2/")
    if not r or "docker-distribution-api-version" not in r[1]:
        return None
    o = Out(w, "Docker registry")
    if r[0] == 401:
        o.row["access"] = "auth required"
        return o
    cat = w.json("/v2/_catalog?n=200") or {}
    repos = cat.get("repositories") or []
    o.row.update(access="none", detail="%d repositories" % len(repos))
    o.add("docker-registry-open", "high", "Docker registry without authentication", "%s serves the registry API without credentials: "
          "%d repositories (%s) can be pulled by anyone — images routinely carry credentials, keys and source — and, unless the "
          "registry is read-only, overwritten with a backdoored image." % (where(w), len(repos), ", ".join(repos[:10]) or "-"),
          {"repositories": repos[:200]}, "Enable registry authentication (htpasswd / token) and TLS; restrict push.")
    return o


def p_kubernetes(w: Web, args):
    v = w.json("/version", ok=(200,))
    if not (isinstance(v, dict) and "gitVersion" in v and "major" in v):
        return None
    if w.json("/pods") is not None:  # a kubelet also serves /version
        return None
    o = Out(w, "Kubernetes API")
    o.row["version"] = v.get("gitVersion", "")
    r = w.req("/api/v1/namespaces")
    if r and r[0] == 200:
        try:
            names = [i["metadata"]["name"] for i in json.loads(r[2]).get("items", [])]
        except (ValueError, KeyError, TypeError):
            names = []
        o.row.update(access="anonymous (reads namespaces)", detail="%d namespaces" % len(names))
        o.add("kubernetes-anonymous-access", "critical", "Kubernetes API readable anonymously", "%s lists namespaces to an "
              "unauthenticated request (%s%s): system:anonymous / system:unauthenticated is bound to a role that reads cluster "
              "objects — often secrets too." % (where(w), v.get("gitVersion"), ", insecure HTTP port" if not w.tls else ""),
              {"version": v.get("gitVersion"), "namespaces": names[:100]},
              "Remove RBAC bindings for system:anonymous / system:unauthenticated; --anonymous-auth=false; disable the insecure port.")
    elif r and r[0] == 403:
        o.row["access"] = "anonymous (no rights)"
    else:
        o.row["access"] = "auth required"
    if r and r[0] in (200, 403):
        rules = anonymous_rules(w)
        if rules:
            o.row["detail"] = ", ".join(x for x in (o.row["detail"], "anonymous rules: " + "; ".join(rules[:4])) if x)
            secrets = [x for x in rules if ("secrets" in x or x.startswith("*")) and any(v in x for v in ("get", "list", "*"))]
            if secrets:
                o.add("kubernetes-anonymous-secrets", "critical", "Anonymous users can read Kubernetes secrets",
                      "The API server's own SelfSubjectRulesReview for the anonymous user in namespace 'default' grants: %s. "
                      "Secrets hold service-account tokens and application credentials: cluster takeover." % "; ".join(secrets[:5]),
                      {"rules": rules[:50]}, "Remove the RoleBinding / ClusterRoleBinding that grants system:anonymous or "
                      "system:unauthenticated access to secrets.")
    return o


def anonymous_rules(w: Web) -> list:
    """Rights of the anonymous user in 'default', as the API server computes them (SelfSubjectRulesReview creates nothing)."""
    body = json.dumps({"kind": "SelfSubjectRulesReview", "apiVersion": "authorization.k8s.io/v1",
                       "spec": {"namespace": "default"}}).encode()
    j = w.json("/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", "POST", body, {"Content-Type": "application/json"}, ok=(200, 201))
    out = []
    for rr in ((j or {}).get("status") or {}).get("resourceRules") or []:
        res = ",".join(rr.get("resources") or [])
        verbs = ",".join(rr.get("verbs") or [])
        if res and verbs and not res.startswith("selfsubject"):
            out.append("%s: %s" % (res, verbs))
    return out


def p_kubelet(w: Web, args):
    r = w.req("/pods")
    if not r:
        return None
    ro = w.port == 10255 or w.tls is False  # the read-only port is plain HTTP; the full kubelet API is always TLS
    o = Out(w, "kubelet" + (" (read-only)" if ro else ""))
    j = None
    if r[0] == 200:
        try:
            j = json.loads(r[2])
        except ValueError:
            return None
    if isinstance(j, dict) and j.get("kind") == "PodList":
        pods = ["%s/%s" % (p["metadata"].get("namespace"), p["metadata"].get("name")) for p in j.get("items", []) if isinstance(p, dict)]
        envs = sum(1 for p in j.get("items", []) for c in p.get("spec", {}).get("containers", []) for e in c.get("env", []) or []
                   if "value" in e)
        o.row.update(access="anonymous", detail="%d pods" % len(pods))
        o.add("kubelet-read-only" if ro else "kubelet-anonymous", "high" if ro else "critical",
              "Kubelet %s without authentication" % ("read-only port" if ro else "API"), "%s lists %d pods (%s)%s. %s" % (
                  where(w), len(pods), ", ".join(pods[:6]), "; %d inline environment values" % envs if envs else "",
                  "Pod specs, environment variables and mounted secrets' names are readable." if ro else
                  "The same API runs commands in any pod on the node (/run, /exec): code execution on every workload there."),
              {"pods": pods[:200], "inline_env_values": envs},
              "--anonymous-auth=false, --authorization-mode=Webhook on the kubelet; --read-only-port=0.")
        return o
    usual = any(n == "kubelet" and w.port in ps for n, _, ps in PROBES)  # a bare 401 means "kubelet" only on its own ports
    if usual and r[0] in (401, 403) and (r[2].strip() in ("Unauthorized", "Forbidden") or "kubelet" in r[2].lower()):
        o.row["access"] = "auth required"
        return o
    return None


def p_etcd(w: Web, args):
    v = w.json("/version")
    if not (isinstance(v, dict) and "etcdserver" in v):
        return None
    o = Out(w, "etcd")
    o.row["version"] = v["etcdserver"]
    key = base64.b64encode(b"\x00").decode()
    cnt = w.json("/v3/kv/range", "POST", json.dumps({"key": key, "range_end": key, "count_only": True}),
                 {"Content-Type": "application/json"})
    if isinstance(cnt, dict) and "header" in cnt:
        n = int(cnt.get("count", 0))
        o.row.update(access="none", detail="%d keys" % n)
        o.add("etcd-open", "critical", "etcd without client authentication", "%s answers the etcd v3 API without client certificates "
              "or a password (etcd %s, %d keys). It holds the full cluster state — for Kubernetes, every Secret in plain text — and "
              "accepts writes." % (where(w), v["etcdserver"], n), {"version": v["etcdserver"], "keys": n},
              "--client-cert-auth=true with --trusted-ca-file; enable etcd auth; listen only on the control-plane network.")
    else:
        o.row["access"] = "auth required"
    return o


def p_consul(w: Web, args):
    j = w.json("/v1/agent/self")
    r = w.req("/v1/agent/self")
    if not isinstance(j, dict) or "Config" not in j:
        if r and r[0] == 403 and "permission denied" in r[2].lower() and ("x-consul" in " ".join(r[1]) or "consul" in r[2].lower()):
            o = Out(w, "Consul")
            o.row["access"] = "ACL token required"
            return o
        return None
    cfg = j.get("Config", {})
    dbg = j.get("DebugConfig", {})
    o = Out(w, "Consul")
    ver = cfg.get("Version", "")
    o.row.update(version=ver, access="none", detail="dc %s, node %s" % (cfg.get("Datacenter", "?"), cfg.get("NodeName", "?")))
    svcs = w.json("/v1/catalog/services") or {}
    script = dbg.get("EnableRemoteScriptChecks") or dbg.get("EnableScriptChecks")
    if script:
        o.add("consul-script-checks", "critical", "Consul remote script checks enabled without ACLs", "%s accepts API requests "
              "without a token and has enable_script_checks on: anyone can register a health check that runs a command on the agent "
              "(remote code execution)." % where(w), {"version": ver}, "enable_script_checks = false (use enable_local_script_checks); enable ACLs (default_policy deny).")
    o.add("consul-no-acl", "high", "Consul API without ACLs", "%s answers /v1/agent/self without an ACL token (Consul %s, %d services in "
          "the catalog): anyone can read the KV store and service catalog, register services and change configuration." % (
              where(w), ver, len(svcs)), {"version": ver, "services": list(svcs)[:100], "acl_enabled": dbg.get("ACLsEnabled")},
          "acl { enabled = true, default_policy = \"deny\" } and tokens for agents and services.")
    return o


def p_nomad(w: Web, args):
    j = w.json("/v1/agent/self")
    if not (isinstance(j, dict) and "config" in j and "stats" in j):
        r = w.req("/v1/agent/self")
        if r and r[0] == 403 and "acl" in r[2].lower() and "nomad" in str(r[1]).lower():
            o = Out(w, "Nomad")
            o.row["access"] = "ACL token required"
            return o
        return None
    o = Out(w, "Nomad")
    ver = ((j.get("config") or {}).get("Version") or {}).get("Version", "")
    o.row["version"] = ver
    jobs = w.json("/v1/jobs")
    if isinstance(jobs, list):
        o.row.update(access="none", detail="%d jobs" % len(jobs))
        o.add("nomad-no-acl", "critical", "Nomad API without ACLs", "%s lists jobs and agent configuration without a token (Nomad %s, %d "
              "jobs): anyone can submit a job (raw_exec / docker / exec driver) and run code on the clients." % (where(w), ver, len(jobs)),
              {"version": ver, "jobs": [x.get("ID") for x in jobs[:100] if isinstance(x, dict)]},
              "Enable ACLs (acl { enabled = true }), mTLS, and disable raw_exec.")
    else:
        o.row["access"] = "ACL token required"
    return o


def p_vault(w: Web, args):
    r = w.req("/v1/sys/health?standbyok=true&perfstandbyok=true")
    try:
        j = json.loads(r[2]) if r else None
    except ValueError:
        j = None
    if not (isinstance(j, dict) and "initialized" in j and "sealed" in j):
        return None
    o = Out(w, "Vault")
    o.row.update(version=j.get("version", ""), access="token",
                 detail="initialized" if j["initialized"] else "NOT initialized")
    if j["sealed"]:
        o.row["detail"] += ", sealed"
    if not j["initialized"]:
        o.add("vault-uninitialized", "critical", "Vault not initialised", "%s reports initialized=false: the first caller of "
              "/v1/sys/init receives the unseal keys and the root token." % where(w), j, "Initialise Vault now, or stop the instance.")
    if not w.tls:
        o.add("vault-no-tls", "medium", "Vault API over plain HTTP", "%s serves the Vault API without TLS: tokens and secrets cross the "
              "network in clear text." % where(w), {}, "Configure the listener with tls_cert_file / tls_key_file (tls_disable = false).")
    return o


def p_jenkins(w: Web, args):
    r = w.req("/login") or w.req("/")
    r0 = w.req("/")
    hdrs = {**(r0[1] if r0 else {}), **(r[1] if r else {})}
    if "x-jenkins" not in hdrs and not (r and "Jenkins" in r[2] and "j_username" in r[2]):
        return None
    ver = hdrs.get("x-jenkins", "")
    o = Out(w, "Jenkins")
    o.row["version"] = ver
    api = w.json("/api/json?tree=jobs[name],useSecurity")
    access = []
    if isinstance(api, dict):
        jobs = [x.get("name") for x in api.get("jobs", []) if isinstance(x, dict)]
        access.append("read")
        o.row["detail"] = "%d jobs" % len(jobs)
        if w.status("/script") == 200 and "Script Console" in (w.req("/script") or (0, {}, ""))[2]:
            access.append("script console")
            o.add("jenkins-script-console", "critical", "Jenkins script console open to anonymous users", "%s serves /script to an "
                  "unauthenticated request: Groovy runs as the Jenkins controller (command execution, every stored credential)." % where(w),
                  {"version": ver}, "Enable security (Manage Jenkins → Security) and remove Overall/Administer from anonymous.")
        o.add("jenkins-anonymous-read", "medium", "Jenkins readable anonymously", "%s lets anonymous users read the instance (%d jobs: "
              "%s): job configs, build logs and console output often contain credentials." % (where(w), len(jobs), ", ".join(jobs[:8]) or "-"),
              {"jobs": jobs[:100]}, "Remove Overall/Read (and Job/Read) from anonymous.")
    s = w.req("/signup")
    if s and s[0] == 200 and re.search(r"Create an account|Sign up", s[2], re.I) and "j_username" not in s[2]:
        access.append("sign-up")
        o.add("jenkins-signup", "medium", "Jenkins self-registration enabled", "%s allows anyone to create an account (/signup); new "
              "users get whatever authenticated users are granted." % where(w), {}, "Disable 'Allow users to sign up'.")
    o.row["access"] = ", ".join(access) or "login required"
    if ver:
        o.versions("Jenkins", ver, "jenkins", "Update Jenkins (LTS) and its plugins.")
    return o


def p_gitlab(w: Web, args):
    r = w.req("/users/sign_in")
    if not r or r[0] != 200 or "gitlab" not in r[2].lower():
        return None
    o = Out(w, "GitLab")
    m = re.search(r'gon\.(?:revision|version)="([^"]+)"', r[2])
    access = []
    up = w.req("/users/sign_up")
    if up and up[0] == 200 and "new_user" in up[2]:
        access.append("sign-up")
        o.add("gitlab-signup", "medium", "GitLab self-registration enabled", "%s lets anyone register an account: internal projects "
              "become readable and CI runners may run the new user's code." % where(w), {},
              "Admin → Settings → Sign-up restrictions: disable or require admin approval / allowed domains.")
    pub = w.json("/api/v4/projects?visibility=public&per_page=100&simple=true")
    if isinstance(pub, list) and pub:
        access.append("%d public projects" % len(pub))
        o.add("gitlab-public-projects", "low", "GitLab projects visible without login", "%s exposes %d public projects to anonymous "
              "users (%s)." % (where(w), len(pub), ", ".join(p.get("path_with_namespace", "?") for p in pub[:8])),
              {"projects": [p.get("path_with_namespace") for p in pub[:100]]},
              "Restrict the 'Public' visibility level (Admin → Visibility) or make the projects internal.")
    o.row.update(access=", ".join(access) or "login required", detail=("revision " + m.group(1)) if m else "")
    return o


def p_prometheus(w: Web, args):
    b = w.json("/api/v1/status/buildinfo")
    if not (isinstance(b, dict) and b.get("status") == "success"):
        return None
    ver = (b.get("data") or {}).get("version", "")
    o = Out(w, "Prometheus")
    t = w.json("/api/v1/targets?state=active") or {}
    active = (t.get("data") or {}).get("activeTargets") or []
    urls = sorted({x.get("scrapeUrl", "") for x in active if isinstance(x, dict)})
    flags = (w.json("/api/v1/status/flags") or {}).get("data") or {}
    admin = str(flags.get("web.enable-admin-api", "")).lower() == "true"
    o.row.update(version=ver, access="none", detail="%d targets%s" % (len(active), ", admin API" if admin else ""))
    o.add("prometheus-open", "medium", "Prometheus API without authentication", "%s answers the Prometheus API without credentials "
          "(%s): %d scrape targets map the internal network (%s) and every metric label — hostnames, versions, sometimes tokens in "
          "URLs — is queryable." % (where(w), ver, len(active), ", ".join(urls[:5]) or "-"), {"version": ver, "targets": urls[:200]},
          "Put Prometheus behind authentication (web.config.file basic_auth / a proxy) and restrict who reaches 9090.")
    if admin:
        o.add("prometheus-admin-api", "high", "Prometheus admin API enabled", "%s runs with --web.enable-admin-api: anyone can delete "
              "series or snapshot the TSDB." % where(w), {}, "Drop --web.enable-admin-api.")
    return o


def p_grafana(w: Web, args):
    h = w.json("/api/health")
    if not (isinstance(h, dict) and "database" in h and "version" in h):
        return None
    o = Out(w, "Grafana")
    ver = h.get("version", "")
    o.row["version"] = ver
    s = w.json("/api/search?limit=100")
    if isinstance(s, list):
        o.row.update(access="anonymous", detail="%d dashboards" % len(s))
        o.add("grafana-anonymous", "medium", "Grafana anonymous access", "%s lets anonymous users browse %d dashboards (%s) and query "
              "their data sources." % (where(w), len(s), ", ".join(x.get("title", "?") for x in s[:6])),
              {"dashboards": [x.get("title") for x in s[:100]]}, "[auth.anonymous] enabled = false.")
    else:
        o.row["access"] = "login required"
    o.versions("Grafana", ver, "grafana", "Update Grafana.")
    return o


def p_kibana(w: Web, args):
    r = w.req("/api/status")
    if not r:
        return None
    if r[0] == 401 and "kbn-" in " ".join(r[1]):
        o = Out(w, "Kibana")
        o.row["access"] = "login required"
        return o
    try:
        j = json.loads(r[2]) if r[0] == 200 else None
    except ValueError:
        j = None
    if not (isinstance(j, dict) and isinstance(j.get("version"), dict) and "number" in j["version"]):
        return None
    o = Out(w, "Kibana")
    ver = j["version"]["number"]
    o.row.update(version=ver, access="none", detail="name %s" % j.get("name", "?"))
    o.add("kibana-no-auth", "high", "Kibana without authentication", "%s serves Kibana %s without a login: Discover / Dev Tools give "
          "access to whatever the Kibana server's Elasticsearch user can read and write." % (where(w), ver), {"version": ver},
          "Enable Elasticsearch security (xpack.security) so Kibana requires a login.")
    o.versions("Kibana", ver, "kibana", "Update Kibana (and Elasticsearch) to a supported release.")
    return o


def p_portainer(w: Web, args):
    s = w.json("/api/status")
    if not (isinstance(s, dict) and "Version" in s and ("InstanceID" in s or "Edition" in s or w.status("/api/users/admin/check") in (204, 404))):
        return None
    o = Out(w, "Portainer")
    o.row["version"] = s.get("Version", "")
    st = w.status("/api/users/admin/check")
    if st == 404:
        o.row.update(access="admin not created")
        o.add("portainer-uninitialized", "critical", "Portainer administrator not created", "%s has no admin user yet "
              "(/api/users/admin/check → 404): the first visitor sets the admin password and controls every connected Docker / "
              "Kubernetes environment." % where(w), {"version": s.get("Version")}, "Finish the setup now or stop the container.")
    else:
        o.row["access"] = "login required"
    return o


def p_jupyter(w: Web, args):
    a = w.json("/api/")
    if not (isinstance(a, dict) and "version" in a and len(a) <= 3):
        return None
    o = Out(w, "Jupyter")
    o.row["version"] = a["version"]
    k = w.json("/api/kernels")
    if isinstance(k, list):
        sessions = w.json("/api/sessions") or []
        o.row.update(access="none", detail="%d kernels, %d sessions" % (len(k), len(sessions)))
        o.add("jupyter-no-auth", "critical", "Jupyter server without a token or password", "%s answers /api/kernels without "
              "authentication (Jupyter server %s): anyone can start a kernel or open a terminal and run code as the notebook "
              "user." % (where(w), a["version"]), {"version": a["version"], "kernels": len(k)},
              "Run with a token / password (ServerApp.token, ServerApp.password); never --NotebookApp.token=''; bind to localhost.")
    else:
        o.row["access"] = "token required"
    return o


def p_airflow(w: Web, args):
    h = w.json("/api/v1/health")
    if not (isinstance(h, dict) and "metadatabase" in h):
        return None
    o = Out(w, "Airflow")
    v = w.json("/api/v1/version") or {}
    o.row["version"] = v.get("version", "")
    d = w.json("/api/v1/dags?limit=100")
    if isinstance(d, dict) and "dags" in d:
        o.row.update(access="none", detail="%d DAGs" % d.get("total_entries", len(d["dags"])))
        o.add("airflow-no-auth", "critical", "Airflow API without authentication", "%s lists DAGs through the REST API without "
              "credentials (auth_backends allows everything): anyone can trigger DAG runs, read variables and connections "
              "(credentials)." % where(w), {"dags": [x.get("dag_id") for x in d["dags"][:100]]},
              "[api] auth_backends = airflow.api.auth.backend.session (or basic_auth); never ...backend.default.")
    else:
        o.row["access"] = "login required"
    return o


def p_sonarqube(w: Web, args):
    s = w.json("/api/system/status")
    if not (isinstance(s, dict) and "status" in s and "version" in s and "id" in s):
        return None
    o = Out(w, "SonarQube")
    o.row["version"] = s.get("version", "")
    c = w.json("/api/components/search?qualifiers=TRK&ps=100")
    if isinstance(c, dict) and "components" in c:
        names = [x.get("key") for x in c["components"]]
        o.row.update(access="anonymous", detail="%d projects" % len(names))
        if names:
            o.add("sonarqube-anonymous", "medium", "SonarQube projects readable anonymously", "%s lists %d projects to anonymous users "
                  "(%s): source code, findings and hotspots are readable without login." % (where(w), len(names), ", ".join(names[:8])),
                  {"projects": names[:100]}, "Administration → Security: Force user authentication = on.")
    else:
        o.row["access"] = "login required"
    return o


def p_teamcity(w: Web, args):
    r = w.req("/login.html")
    if not r or "teamcity" not in r[2].lower():
        return None
    o = Out(w, "TeamCity")
    m = re.search(r"Version\s*(?:</[^>]+>\s*)?(\d{4}\.\d+(?:\.\d+)?)", r[2]) or re.search(r"TeamCity[^0-9]{0,40}(\d{4}\.\d+(?:\.\d+)?)", r[2])
    ver = m.group(1) if m else ""
    o.row.update(version=ver, access="guest" if "guestLogin" in r[2] or "Log in as guest" in r[2] else "login required")
    if "Log in as guest" in r[2] or "guestLogin" in r[2]:
        o.add("teamcity-guest", "medium", "TeamCity guest login enabled", "%s offers 'Log in as guest': projects, build logs and "
              "artifacts visible to the guest role are readable by anyone." % where(w), {}, "Disable guest login.")
    if ver:
        o.versions("TeamCity", ver, "teamcity", "Update TeamCity.")
    return o


def p_nexus(w: Web, args):
    r = w.req("/service/rest/v1/status")
    srv = (r[1].get("server", "") if r else "")
    if not r or "nexus" not in srv.lower():
        return None
    o = Out(w, "Nexus Repository")
    m = re.search(r"Nexus/(\d+\.\d+\.\d+)", srv)
    ver = m.group(1) if m else ""
    o.row["version"] = ver
    repos = w.json("/service/rest/v1/repositories")
    if isinstance(repos, list):
        o.row.update(access="anonymous", detail="%d repositories" % len(repos))
        o.add("nexus-anonymous", "low", "Nexus anonymous access", "%s lets anonymous users list %d repositories (%s) and download "
              "their artifacts." % (where(w), len(repos), ", ".join(x.get("name", "?") for x in repos[:8])),
              {"repositories": [x.get("name") for x in repos[:100]]}, "Security → Anonymous Access: disable, or limit to public proxies.")
    else:
        o.row["access"] = "login required"
    if ver:
        o.versions("Nexus Repository", ver, "nexus", "Update Nexus Repository 3.")
    return o


def p_argocd(w: Web, args):
    v = w.json("/api/version")
    if not (isinstance(v, dict) and "Version" in v and ("KustomizeVersion" in v or "HelmVersion" in v or "Platform" in v)):
        return None
    o = Out(w, "Argo CD")
    ver = str(v.get("Version", "")).lstrip("v").split("+")[0]
    o.row["version"] = ver
    apps = w.json("/api/v1/applications")
    if isinstance(apps, dict) and "items" in apps:
        names = [a.get("metadata", {}).get("name") for a in apps.get("items") or []]
        o.row.update(access="anonymous", detail="%d applications" % len(names))
        o.add("argocd-anonymous", "high", "Argo CD readable anonymously", "%s lists %d applications to an unauthenticated user (%s): "
              "anonymous access is enabled, exposing repositories, cluster destinations and rendered manifests (often with "
              "secrets in Helm values)." % (where(w), len(names), ", ".join(n for n in names[:8] if n) or "-"),
              {"version": ver, "applications": names[:100]}, "argocd-cm: users.anonymous.enabled: \"false\"; review policy.default in argocd-rbac-cm.")
    else:
        o.row["access"] = "login required"
    if ver:
        o.versions("Argo CD", ver, "argocd", "Update Argo CD.")
    return o


def p_rancher(w: Web, args):
    v = w.json("/rancherversion")
    if not (isinstance(v, dict) and "Version" in v and "GitCommit" in v):
        return None
    o = Out(w, "Rancher")
    ver = str(v.get("Version", "")).lstrip("v")
    o.row.update(version=ver, access="login required", detail="manages Kubernetes clusters")
    if ver:
        o.versions("Rancher", ver, "rancher", "Update Rancher.")
    return o


def p_gitea(w: Web, args):
    v = w.json("/api/v1/version")
    if not (isinstance(v, dict) and "version" in v and len(v) <= 3):
        return None
    page = w.req("/user/sign_up")
    body = page[2] if page else ""
    prod = "Forgejo" if "forgejo" in body.lower() else "Gogs" if "gogs" in body.lower() else "Gitea"
    o = Out(w, prod)
    ver = str(v.get("version", "")).split("+")[0]
    o.row["version"] = ver
    repos = w.json("/api/v1/repos/search?limit=50")
    names = [r.get("full_name") for r in (repos or {}).get("data", [])] if isinstance(repos, dict) else []
    signup = bool(page and page[0] == 200 and 'name="password"' in body and "retype" in body.lower())
    o.row.update(access="anonymous" if names else "login required",
                 detail=", ".join(x for x in ("%d public repositories" % len(names) if names else "", "self-registration open" if signup else "") if x))
    if signup:
        o.add("gitea-open-registration", "medium", "%s self-registration is open" % prod, "%s offers the sign-up form: anyone on the "
              "network can create an account and read every repository visible to signed-in users (internal visibility)." % where(w),
              {"version": ver}, "[service] DISABLE_REGISTRATION = true (or ALLOW_ONLY_EXTERNAL_REGISTRATION).")
    if names:
        o.add("gitea-public-repos", "low", "%s repositories readable without login" % prod, "%s lists %d repositories to anonymous users "
              "(%s). Check them for credentials and internal configuration." % (where(w), len(names), ", ".join(names[:8])),
              {"repositories": names}, "Make internal repositories private, or set REQUIRE_SIGNIN_VIEW = true.")
    if ver and prod != "Gogs":
        o.versions(prod, ver, prod.lower(), "Update %s." % prod)
    return o


def p_artifactory(w: Web, args):
    r = w.req("/artifactory/api/system/ping")
    if not r or r[0] != 200 or r[2].strip() != "OK":
        return None
    o = Out(w, "JFrog Artifactory")
    v = w.json("/artifactory/api/system/version") or {}
    ver = str(v.get("version", ""))
    o.row["version"] = ver
    repos = w.json("/artifactory/api/repositories")
    if isinstance(repos, list) and repos:
        keys = [x.get("key") for x in repos]
        o.row.update(access="anonymous", detail="%d repositories" % len(keys))
        o.add("artifactory-anonymous", "medium", "Artifactory repositories listed anonymously", "%s lists %d repositories to anonymous "
              "users (%s); artifacts readable by the anonymous user can be downloaded by anyone." % (where(w), len(keys), ", ".join(keys[:8])),
              {"version": ver, "repositories": keys[:100]}, "Administration → Security: disable 'Allow Anonymous Access', or limit its permission targets.")
    else:
        o.row["access"] = "login required"
    if ver:
        o.versions("Artifactory", ver, "artifactory", "Update Artifactory.")
    return o


def p_harbor(w: Web, args):
    s = w.json("/api/v2.0/systeminfo")
    if not (isinstance(s, dict) and ("harbor_version" in s or "auth_mode" in s)):
        return None
    o = Out(w, "Harbor")
    ver = str(s.get("harbor_version", "")).lstrip("v").split("-")[0]
    o.row["version"] = ver
    projects = w.json("/api/v2.0/projects?page_size=100") or []
    names = [p.get("name") for p in projects if isinstance(p, dict)] if isinstance(projects, list) else []
    o.row.update(access="anonymous (public projects)" if names else "login required",
                 detail=", ".join(x for x in ("auth " + str(s.get("auth_mode", "?")), "%d public projects" % len(names) if names else "",
                                              "self-registration" if s.get("self_registration") else "") if x))
    if s.get("self_registration"):
        o.add("harbor-self-registration", "medium", "Harbor self-registration enabled", "%s lets anyone create an account (auth mode %s): "
              "new users can pull from every public project and create projects of their own." % (where(w), s.get("auth_mode")),
              {"version": ver}, "Configuration → Authentication: uncheck 'Allow Self-Registration'.")
    if names:
        o.add("harbor-public-projects", "low", "Harbor public projects", "%s serves %d public projects to anonymous users (%s): their images "
              "can be pulled without credentials." % (where(w), len(names), ", ".join(names[:8])), {"projects": names},
              "Make internal projects private.")
    if ver:
        o.versions("Harbor", ver, "harbor", "Update Harbor.")
    return o


def p_awx(w: Web, args):
    p = w.json("/api/v2/ping/")
    if not (isinstance(p, dict) and "version" in p and ("active_node" in p or "instances" in p)):
        return None
    o = Out(w, "AWX / Ansible Automation Platform")
    ver = str(p.get("version", ""))
    nodes = [i.get("node") for i in p.get("instances") or [] if isinstance(i, dict)]
    o.row.update(version=ver, access="login required", detail="nodes: " + ", ".join(nodes[:5]) if nodes else "")
    return o


def p_rundeck(w: Web, args):
    r = w.req("/user/login")
    if not r or "rundeck" not in r[2].lower():
        return None
    o = Out(w, "Rundeck")
    m = re.search(r"(?:Rundeck|data-version=\")[^0-9]{0,40}(\d+\.\d+\.\d+)", r[2])
    ver = m.group(1) if m else ""
    o.row.update(version=ver, access="login required")
    if ver:
        o.versions("Rundeck", ver, "rundeck", "Update Rundeck.")
    return o


def p_k8s_dashboard(w: Web, args):
    r = w.req("/")
    if not r or "kubernetes dashboard" not in r[2].lower():
        return None
    o = Out(w, "Kubernetes Dashboard")
    sk = w.json("/api/v1/login/skippable")
    o.row["access"] = "skip login" if isinstance(sk, dict) and sk.get("skippable") else "token required"
    if o.row["access"] == "skip login":
        o.add("k8s-dashboard-skip-login", "high", "Kubernetes Dashboard allows skipping login", "%s offers 'Skip' on the login page "
              "(--enable-skip-login): anyone gets the dashboard service account's rights — in old installs cluster-admin." % where(w),
              {}, "Remove --enable-skip-login, give the dashboard service account minimal RBAC, require tokens / OIDC.")
    return o


PROBES = [("docker", p_docker, (2375, 2376, 4243)), ("registry", p_registry, (5000, 5001, 5043)),
          ("kubelet", p_kubelet, (10250, 10255)), ("kubernetes", p_kubernetes, (6443, 8443, 443, 8080, 16443)),
          ("etcd", p_etcd, (2379, 4001)), ("consul", p_consul, (8500, 8501)), ("nomad", p_nomad, (4646,)),
          ("vault", p_vault, (8200,)), ("jenkins", p_jenkins, (8080, 8443, 80, 443)), ("gitlab", p_gitlab, (80, 443, 8929)),
          ("prometheus", p_prometheus, (9090,)), ("grafana", p_grafana, (3000,)), ("kibana", p_kibana, (5601,)),
          ("portainer", p_portainer, (9000, 9443)), ("jupyter", p_jupyter, (8888, 8889)), ("airflow", p_airflow, (8080, 8793)),
          ("sonarqube", p_sonarqube, (9000,)), ("teamcity", p_teamcity, (8111,)), ("nexus", p_nexus, (8081,)),
          ("argocd", p_argocd, (80, 443, 8080)), ("rancher", p_rancher, (80, 443)), ("gitea", p_gitea, (3000, 80, 443)),
          ("artifactory", p_artifactory, (8081, 8082)), ("harbor", p_harbor, (80, 443)), ("awx", p_awx, (80, 443, 8052)),
          ("rundeck", p_rundeck, (4440,)), ("k8s-dashboard", p_k8s_dashboard, (8443, 443, 9090))]
DEFAULT_PORTS = sorted({p for _, _, ports in PROBES for p in ports if p not in (80, 443)})


def audit(t: core.Target, args):
    w = Web(t.host, t.port, args.timeout)
    try:
        s = socket.create_connection((t.host, t.port), timeout=CONNECT_TIMEOUT[0])
        s.close()
    except OSError:
        return None
    chosen = [p for p in PROBES if (not args.only or p[0] in args.only)]
    own = [p for p in chosen if t.port in p[2]]
    order = own + ([p for p in chosen if p not in own] if (args.all_probes or not own) else [])
    rows, findings = [], []
    for name, fn, _ in order:
        try:
            o = fn(w, args)
        except Exception as e:  # one probe's surprise must not hide the others
            core.debug("%s:%d %s probe: %r" % (t.host, t.port, name, e))
            o = None
        if o:
            r, f = o.done()
            rows += r
            findings += f
            break
    return (rows, findings) if rows else None


async def run(args) -> int:
    CONNECT_TIMEOUT[0] = args.connect_timeout
    targets = core.build_targets(args, services=("http", "https", "http-alt", "https-alt", "http-proxy", "docker", "kubernetes",
                                                  "etcd", "consul", "vault", "jenkins", "prometheus", "grafana", "kibana"),
                                 ports=tuple(DEFAULT_PORTS) + (80, 443))
    targets = core.with_ports(targets, args.ports or DEFAULT_PORTS)
    report = core.Report("devopsexposure", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "ports")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("service", "SERVICE"), ("version", "VERSION"), ("access", "ACCESS"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("devopsexposure", "DevOps / container / orchestration exposure: Docker API and registries, Kubernetes API and "
                         "kubelets, etcd, Consul, Nomad, Vault, Jenkins, GitLab, Prometheus, Grafana, Kibana, Portainer, Jupyter, Airflow, "
                         "SonarQube, TeamCity, Nexus. Read-only requests.", __version__,
                         epilog="examples:\n  devopsexposure 10.0.0.0/24\n  devopsexposure --from portprobe.json -o devops.json\n"
                                "  devopsexposure 10.0.0.5 -p 80,443 --all-probes")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: every service's usual port)")
    g.add_argument("--only", type=lambda s: [x.strip() for x in s.split(",") if x.strip()],
                   help="only these probes (comma-separated: " + ", ".join(n for n, _, _ in PROBES) + ")")
    g.add_argument("--all-probes", action="store_true", help="try every probe on every port, not only the ones usual for it")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=6.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
