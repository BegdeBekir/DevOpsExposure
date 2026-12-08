import argparse
import socket

import fake_devops as fd

from devopsexposure import _core as core
from devopsexposure import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, only=None, all_probes=False)
    a.__dict__.update(kw)
    return a


def run(routes, port_hint=None, server="", headers=None, **kw):
    """Serve routes on a random port; port_hint makes the audit treat it as that usual port (probe order)."""
    s = fd.serve(0, fd.handler(routes, server=server, headers=headers), "127.0.0.1")
    port = s.getsockname()[1]
    orig = cli.PROBES
    try:
        if port_hint:
            cli.PROBES = [(n, f, tuple(ps) + ((port,) if port_hint in ps else ())) for n, f, ps in orig]
        return cli.audit(core.Target("127.0.0.1", port), args(**kw))
    finally:
        cli.PROBES = orig
        s.close()


def checks(res):
    return {f.check: f for f in res[1]}


def test_docker():
    res = run(fd.DOCKER, 2375)
    c = checks(res)
    assert res[0][0]["service"] == "Docker Engine API" and "14 containers" in res[0][0]["detail"]
    assert c["docker-api-open"].severity == "critical" and "build-agent-03" in c["docker-api-open"].detail


def test_registry_open_and_auth():
    c = checks(run(fd.REGISTRY, 5000))
    assert "payments/api" in c["docker-registry-open"].evidence["repositories"]
    res = run(fd.REGISTRY_AUTH, 5000)
    assert res[0][0]["access"] == "auth required" and not res[1]


def test_kubernetes():
    c = checks(run(fd.K8S, 6443))
    f = c["kubernetes-anonymous-access"]
    assert f.severity == "critical" and "kube-system" in f.evidence["namespaces"] and "insecure HTTP port" in f.detail
    res = run(fd.K8S_LOCKED, 6443)
    assert res[0][0]["access"] == "anonymous (no rights)" and not res[1]


def test_kubelet_is_not_api_server():
    res = run(fd.KUBELET, 10255)
    assert res[0][0]["service"] == "kubelet (read-only)"
    f = checks(res)["kubelet-read-only"]
    assert f.severity == "high" and f.evidence["inline_env_values"] == 1 and "payments/api-7d9f" in f.evidence["pods"]


def test_kubelet_locked():
    res = run(fd.KUBELET_LOCKED, 10250)
    assert res[0][0]["access"] == "auth required" and not res[1]


def test_etcd():
    res = run(fd.ETCD, 2379)
    assert checks(res)["etcd-open"].evidence["keys"] == 1843


def test_consul_and_nomad():
    c = checks(run(fd.CONSUL, 8500))
    assert c["consul-script-checks"].severity == "critical" and c["consul-no-acl"].severity == "high"
    assert "payments-api" in c["consul-no-acl"].evidence["services"]
    no_script = {"/v1/agent/self": (200, {"Config": {"Version": "1.15.2"}, "DebugConfig": {"ACLsEnabled": False}}, {})}
    c = checks(run(no_script, 8500))
    assert "consul-script-checks" not in c and "consul-no-acl" in c
    c = checks(run(fd.NOMAD, 4646))
    assert c["nomad-no-acl"].evidence["jobs"] == ["payments-api", "nightly-backup"]


def test_vault():
    c = checks(run(fd.VAULT, 8200))
    assert c["vault-uninitialized"].severity == "critical" and "vault-no-tls" in c
    ok = {"/v1/sys/health": (200, {"initialized": True, "sealed": False, "version": "1.15.0"}, {})}
    res = run(ok, 8200)
    assert res[0][0]["detail"] == "initialized" and set(checks(res)) == {"vault-no-tls"}


def test_jenkins():
    res = run(fd.JENKINS, 8080, headers={"X-Jenkins": "2.303.1"})
    c = checks(res)
    assert c["jenkins-script-console"].severity == "critical" and "jenkins-anonymous-read" in c
    assert "jenkins-cve-2024-23897" in c and res[0][0]["access"] == "read, script console"


def test_jenkins_secured():
    sec = {"/login": (200, "<form><input name=j_username></form> Jenkins", {}), "/api/json": (403, "", {}), "/script": (403, "", {})}
    res = run(sec, 8080, headers={"X-Jenkins": "2.462.3"})
    assert res[0][0]["access"] == "login required" and not res[1]


def test_prometheus_grafana_kibana():
    c = checks(run(fd.PROM, 9090))
    assert "db01.corp.local" in c["prometheus-open"].detail and c["prometheus-admin-api"].severity == "high"
    c = checks(run(fd.GRAFANA, 3000))
    assert "grafana-anonymous" in c and "grafana-cve-2021-43798" in c
    c = checks(run(fd.KIBANA, 5601))
    assert c["kibana-no-auth"].severity == "high" and "kibana-cve-2019-7609" in c and "kibana-eol" in c


def test_portainer_jupyter_teamcity_nexus():
    assert "portainer-uninitialized" in checks(run(fd.PORTAINER, 9000))
    assert checks(run(fd.JUPYTER, 8888))["jupyter-no-auth"].severity == "critical"
    c = checks(run(fd.TEAMCITY, 8111))
    assert "teamcity-guest" in c and "teamcity-cve-2023-42793" in c
    res = run(fd.NEXUS, 8081, server="Nexus/3.70.1-02 (OSS)")
    c = checks(res)
    assert res[0][0]["version"] == "3.70.1" and "nexus-anonymous" in c and not any("cve" in k for k in c)


def test_airflow_sonarqube_gitlab():
    air = {"/api/v1/health": (200, {"metadatabase": {"status": "healthy"}}, {}), "/api/v1/version": (200, {"version": "2.5.1"}, {}),
           "/api/v1/dags": (200, {"dags": [{"dag_id": "etl"}], "total_entries": 1}, {})}
    assert checks(run(air, 8793))["airflow-no-auth"].evidence["dags"] == ["etl"]
    sq = {"/api/system/status": (200, {"id": "x", "version": "9.9", "status": "UP"}, {}),
          "/api/components/search": (200, {"components": [{"key": "payments-api"}]}, {})}
    assert "sonarqube-anonymous" in checks(run(sq, 9000))
    gl = {"/users/sign_in": (200, "<html>GitLab Community Edition</html>", {}),
          "/users/sign_up": (200, "<form id=new_user></form>", {}),
          "/api/v4/projects": (200, [{"path_with_namespace": "infra/ansible"}], {})}
    c = checks(run(gl, 443))
    assert "gitlab-signup" in c and c["gitlab-public-projects"].evidence["projects"] == ["infra/ansible"]


def test_unknown_port_tries_every_probe_and_plain_site_is_ignored():
    res = run(fd.DOCKER)  # random port, no hint: every probe is tried
    assert res[0][0]["service"] == "Docker Engine API"
    assert run({"/": (200, "<html>intranet</html>", {})}) is None


def test_only_filter_and_closed_port():
    assert run(fd.DOCKER, only=["registry"]) is None
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args()) is None


def test_tls_fallback_on_https_hint():
    calls = []
    orig = cli.http_req

    def fake(host, port, path, timeout, tls=False, *a, **kw):
        calls.append(tls)
        if not tls:
            return 400, {}, "Client sent an HTTP request to an HTTPS server."
        return 200, {}, '{"etcdserver": "3.5.9"}'
    cli.http_req = fake
    try:
        w = cli.Web("h", 2379, 1)
        assert w.json("/version") == {"etcdserver": "3.5.9"} and w.tls is True and calls == [False, True]
        w.json("/version")
        assert calls == [False, True]  # cached
    finally:
        cli.http_req = orig


# -- final-pass additions -------------------------------------------------------------
RULES = {"status": {"resourceRules": [
    {"verbs": ["create"], "apiGroups": ["authorization.k8s.io"], "resources": ["selfsubjectrulesreviews"]},
    {"verbs": ["get", "list"], "apiGroups": [""], "resources": ["secrets", "configmaps"]}]}}


def test_kubernetes_anonymous_rules():
    routes = dict(fd.K8S_LOCKED, **{"POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews": (201, RULES, {})})
    res = run(routes, 6443)
    f = checks(res)["kubernetes-anonymous-secrets"]
    assert f.severity == "critical" and f.evidence["rules"] == ["secrets,configmaps: get,list"]
    assert "anonymous rules" in res[0][0]["detail"]
    harmless = {"status": {"resourceRules": [{"verbs": ["get"], "resources": ["namespaces"]}]}}
    routes = dict(fd.K8S_LOCKED, **{"POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews": (201, harmless, {})})
    assert "kubernetes-anonymous-secrets" not in checks(run(routes, 6443))


def test_argocd():
    base = {"/api/version": (200, {"Version": "v2.8.4+c279299", "KustomizeVersion": "v5", "HelmVersion": "v3"}, {})}
    res = run(dict(base, **{"/api/v1/applications": (200, {"items": [{"metadata": {"name": "payments"}}]}, {})}), 8080)
    assert res[0][0]["service"] == "Argo CD" and res[0][0]["version"] == "2.8.4"
    assert checks(res)["argocd-anonymous"].evidence["applications"] == ["payments"]
    res = run(dict(base, **{"/api/v1/applications": (401, {"error": "no session"}, {})}), 8080)
    assert res[0][0]["access"] == "login required" and "argocd-anonymous" not in checks(res)


def test_gitea_registration_and_public_repos():
    routes = {"/api/v1/version": (200, {"version": "1.21.4"}, {}),
              "/user/sign_up": (200, "<form><input name=\"password\"><input name=\"retype\"></form>Gitea", {}),
              "/api/v1/repos/search": (200, {"ok": True, "data": [{"full_name": "ops/ansible"}]}, {})}
    res = run(routes, 3000)
    c = checks(res)
    assert res[0][0]["service"] == "Gitea" and "gitea-open-registration" in c and c["gitea-public-repos"].evidence["repositories"] == ["ops/ansible"]


def test_harbor():
    routes = {"/api/v2.0/systeminfo": (200, {"harbor_version": "v2.9.1-abc", "auth_mode": "db_auth", "self_registration": True}, {}),
              "/api/v2.0/projects": (200, [{"name": "library"}], {})}
    res = run(routes, 443)
    c = checks(res)
    assert res[0][0]["version"] == "2.9.1" and "harbor-self-registration" in c and "harbor-public-projects" in c


def test_artifactory_awx_dashboard():
    res = run({"/artifactory/api/system/ping": (200, "OK", {}), "/artifactory/api/system/version": (200, {"version": "7.71.5"}, {}),
               "/artifactory/api/repositories": (200, [{"key": "libs-release"}], {})}, 8082)
    assert res[0][0]["version"] == "7.71.5" and "artifactory-anonymous" in checks(res)
    res = run({"/api/v2/ping/": (200, {"version": "23.3.1", "active_node": "awx-1", "instances": [{"node": "awx-1"}]}, {})}, 8052)
    assert res[0][0]["service"].startswith("AWX") and res[0][0]["version"] == "23.3.1" and not res[1]
    res = run({"/": (200, "<title>Kubernetes Dashboard</title>", {}), "/api/v1/login/skippable": (200, {"skippable": True}, {})}, 9090)
    assert checks(res)["k8s-dashboard-skip-login"].severity == "high"
