"""Lab / test stub: DevOps services in their exposed state. Docker API (2375), registry (5000), Kubernetes API with an
anonymous binding (6443, TLS), kubelet anonymous (10250, TLS) and read-only (10255), etcd without client auth (2379),
Consul without ACLs and with script checks (8500), Nomad (4646), Vault uninitialised (8200), Jenkins with anonymous
admin (8080), Prometheus with the admin API (9090), Grafana anonymous (3000), Kibana without security (5601), Portainer
before setup (9000), Jupyter without a token (8888), TeamCity (8111) and Nexus (8081). GET-only, canned answers."""
import json
import re
import os
import socket
import ssl
import struct
import threading


def handler(routes, server="", headers=None):
    """routes: {path or 'METHOD path': (status, body, headers)}; unknown → 404."""
    def h(c):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
        # read the request body too: closing with unread data makes Windows reset the connection before the reply arrives
        head_raw, _, rest = data.partition(b"\r\n\r\n")
        m = re.search(rb"(?im)^content-length:\s*(\d+)", head_raw)
        need = int(m.group(1)) if m else 0
        while len(rest) < need:
            chunk = c.recv(4096)
            if not chunk:
                break
            rest += chunk
        line = data.split(b"\r\n", 1)[0].decode()
        method, target = line.split()[:2]
        res = routes.get("%s %s" % (method, target)) or routes.get(target) or routes.get(target.split("?")[0]) or (404, "not found", {})
        status, body, hdrs = res
        if not isinstance(body, (str, bytes)):
            body = json.dumps(body)
            hdrs = dict(hdrs, **{"Content-Type": "application/json"})
        body = body.encode() if isinstance(body, str) else body
        head = "HTTP/1.1 %d X\r\nContent-Length: %d\r\nConnection: close\r\n" % (status, len(body))
        if server:
            head += "Server: %s\r\n" % server
        for k, v in dict(headers or {}, **hdrs).items():
            head += "%s: %s\r\n" % (k, v)
        c.sendall(head.encode() + b"\r\n" + body)
    return h


DOCKER = {"/version": (200, {"Version": "20.10.7", "ApiVersion": "1.41", "Os": "linux", "KernelVersion": "5.4.0-150-generic"}, {}),
          "/info": (200, {"Containers": 14, "Images": 37, "OperatingSystem": "Ubuntu 20.04.6 LTS", "Name": "build-agent-03"}, {})}
REGISTRY = {"/v2/": (200, {}, {"Docker-Distribution-Api-Version": "registry/2.0"}),
            "/v2/_catalog": (200, {"repositories": ["base/python", "payments/api", "payments/worker", "infra/vault-agent"]},
                             {"Docker-Distribution-Api-Version": "registry/2.0"})}
REGISTRY_AUTH = {"/v2/": (401, {"errors": [{"code": "UNAUTHORIZED"}]}, {"Docker-Distribution-Api-Version": "registry/2.0",
                                                                       "WWW-Authenticate": 'Basic realm="Registry"'})}
K8S = {"/version": (200, {"major": "1", "minor": "21", "gitVersion": "v1.21.14"}, {}),
       "/api/v1/namespaces": (200, {"kind": "NamespaceList", "items": [{"metadata": {"name": n}} for n in
                                                                       ("default", "kube-system", "payments", "monitoring")]}, {})}
K8S_LOCKED = {"/version": (200, {"major": "1", "minor": "29", "gitVersion": "v1.29.3"}, {}),
              "/api/v1/namespaces": (403, {"kind": "Status", "reason": "Forbidden"}, {})}
PODS = {"kind": "PodList", "items": [
    {"metadata": {"namespace": "payments", "name": "api-7d9f"}, "spec": {"containers": [{"name": "api", "env": [
        {"name": "DB_PASSWORD", "value": "Winter2024!"}, {"name": "TOKEN", "valueFrom": {"secretKeyRef": {"name": "t"}}}]}]}},
    {"metadata": {"namespace": "kube-system", "name": "coredns-5d78"}, "spec": {"containers": [{"name": "coredns"}]}}]}
KUBELET = {"/pods": (200, PODS, {}), "/version": (200, {"major": "1", "minor": "21", "gitVersion": "v1.21.14"}, {})}
KUBELET_LOCKED = {"/pods": (401, "Unauthorized", {})}
ETCD = {"/version": (200, {"etcdserver": "3.4.13", "etcdcluster": "3.4.0"}, {}),
        "POST /v3/kv/range": (200, {"header": {"cluster_id": "1", "revision": "9921"}, "count": "1843"}, {})}
CONSUL = {"/v1/agent/self": (200, {"Config": {"Datacenter": "dc1", "NodeName": "consul-01", "Version": "1.9.3"},
                                   "DebugConfig": {"ACLsEnabled": False, "EnableRemoteScriptChecks": True}}, {}),
          "/v1/catalog/services": (200, {"consul": [], "payments-api": ["v2"], "vault": ["active"]}, {})}
NOMAD = {"/v1/agent/self": (200, {"config": {"Version": {"Version": "1.1.2"}}, "stats": {}}, {}),
         "/v1/jobs": (200, [{"ID": "payments-api"}, {"ID": "nightly-backup"}], {})}
VAULT = {"/v1/sys/health": (501, {"initialized": False, "sealed": True, "standby": False, "version": "1.8.4"}, {})}
JENKINS = {"/login": (200, "<html><title>Sign in [Jenkins]</title><form name=login><input name=j_username></form></html>", {}),
           "/": (200, "<html>Dashboard [Jenkins]</html>", {}),
           "/api/json": (200, {"jobs": [{"name": "deploy-prod"}, {"name": "build-payments"}], "useSecurity": False}, {}),
           "/script": (200, "<html><title>Script Console [Jenkins]</title></html>", {}),
           "/signup": (404, "", {})}
PROM = {"/api/v1/status/buildinfo": (200, {"status": "success", "data": {"version": "2.26.0"}}, {}),
        "/api/v1/targets": (200, {"status": "success", "data": {"activeTargets": [
            {"scrapeUrl": "http://10.10.5.21:9100/metrics"}, {"scrapeUrl": "http://db01.corp.local:9187/metrics"},
            {"scrapeUrl": "https://vault.corp.local:8200/v1/sys/metrics?format=prometheus"}]}}, {}),
        "/api/v1/status/flags": (200, {"status": "success", "data": {"web.enable-admin-api": "true"}}, {})}
GRAFANA = {"/api/health": (200, {"commit": "abc", "database": "ok", "version": "8.2.6"}, {}),
           "/api/search": (200, [{"title": "Payments overview"}, {"title": "Node exporter"}], {})}
KIBANA = {"/api/status": (200, {"name": "kibana-01", "version": {"number": "6.5.4"}, "status": {}}, {"kbn-name": "kibana-01"})}
PORTAINER = {"/api/status": (200, {"Version": "2.9.0", "InstanceID": "0d7e"}, {}),
             "/api/users/admin/check": (404, {"message": "No administrator account found"}, {})}
JUPYTER = {"/api/": (200, {"version": "1.13.5"}, {}), "/api/kernels": (200, [{"id": "k1", "name": "python3"}], {}),
           "/api/sessions": (200, [], {})}
TEAMCITY = {"/login.html": (200, "<html><title>Log in to TeamCity</title><a href='/guestLogin.html'>Log in as guest</a>"
                                 "<span class='version'>Version 2023.05.2 (build 129203)</span></html>", {})}
NEXUS = {"/service/rest/v1/status": (200, "", {}),
         "/service/rest/v1/repositories": (200, [{"name": "maven-releases"}, {"name": "npm-internal"}], {})}


def serve(port, h, bind="0.0.0.0", tls=None):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(16)
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.settimeout(5)

            def run(c=c):
                try:
                    if ctx:
                        first = c.recv(1, socket.MSG_PEEK)
                        if first and first[:1] != b"\x16":
                            c.recv(4096)
                            c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
                            return
                        c = ctx.wrap_socket(c, server_side=True)
                    h(c)
                except (OSError, ValueError, ssl.SSLError):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


if __name__ == "__main__":
    pem = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_selfsigned.pem")
    serve(2375, handler(DOCKER, server="Docker/20.10.7 (linux)"))
    serve(5000, handler(REGISTRY))
    serve(6443, handler(K8S), tls=pem)
    serve(10250, handler(KUBELET), tls=pem)
    serve(10255, handler(KUBELET))
    serve(2379, handler(ETCD))
    serve(8500, handler(CONSUL))
    serve(4646, handler(NOMAD))
    serve(8200, handler(VAULT))
    serve(8080, handler(JENKINS, server="Jetty(9.4.43)", headers={"X-Jenkins": "2.303.1"}))
    serve(9090, handler(PROM))
    serve(3000, handler(GRAFANA))
    serve(5601, handler(KIBANA))
    serve(9000, handler(PORTAINER))
    serve(8888, handler(JUPYTER))
    serve(8111, handler(TEAMCITY))
    serve(8081, handler(NEXUS, server="Nexus/3.29.0-02 (OSS)"))
    threading.Event().wait()
