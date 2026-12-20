"""Black-box CLI and wire tests. No third-party Python dependencies or external services."""
import base64
import contextlib
import hashlib
import hmac
import http.client
import http.server
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse as url

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / ".lake/build/bin/mcp-gateway"
V = "2026-07-28"
CLIENT = "demo"
REDIRECT = "http://127.0.0.1:7777/callback"
VERIFIER = "a" * 48
META = {"io.modelcontextprotocol/protocolVersion": V,
        "io.modelcontextprotocol/clientCapabilities": {}}


def b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(base, path, status=200, *, form=None, headers=None, body=None):
    h = dict(headers or {})
    if form is not None:
        body = url.urlencode(form)
        h.setdefault("Origin", base)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    conn = http.client.HTTPConnection(url.urlsplit(base).netloc, timeout=6)
    try:
        conn.request("GET" if body is None else "POST", path, body, h)
        r = conn.getresponse()
        data = r.read().decode()
        assert r.status == status, (path.split("?")[0], status, r.status, data[:90])
        return r.headers, data
    finally:
        conn.close()


class Upstream(http.server.BaseHTTPRequestHandler):
    seen = []
    auth_requests = []

    def log_message(self, *args):
        pass

    def reply(self, value, status=200, headers=None):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/token":
            fields = url.parse_qs(body.decode())
            self.auth_requests.append(fields)
            self.reply({"access_token": "access-upstream", "refresh_token": "refresh-upstream",
                        "token_type": "Bearer", "expires_in": 3600})
            return
        j = json.loads(body)
        method = j["method"]
        params = j.get("params", {})
        auth = self.headers.get("Authorization")
        self.seen.append((self.path, method, params, auth, self.headers.get("Mcp-Name")))
        if method == "subscriptions/listen":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for name, fields in [
                ("subscriptions/acknowledged", {"notifications": params["notifications"]}),
                ("resources/updated", {"uri": "doc://not-requested"}),
                ("resources/updated", {"uri": "doc://a/b", "detail": "通知"}),
            ]:
                msg = {"jsonrpc": "2.0", "method": "notifications/" + name, "params": fields}
                raw = json.dumps(msg, ensure_ascii=False).encode()
                self.wfile.write(b"data: " + raw[:-4])
                self.wfile.flush()
                time.sleep(.025)
                self.wfile.write(raw[-4:] + b"\n\n")
            self.wfile.flush()
            time.sleep(.6)
            return
        if method == "server/discover":
            result = {"capabilities": {"tools": {}, "resources": {}}}
        elif method == "tools/list":
            result = {"tools": [{"name": "tail" if "cursor" in params else "echo__nested",
                                 "inputSchema": {"type": "object"}}]}
            if "cursor" not in params:
                result["nextCursor"] = "2"
        elif method == "resources/list":
            result = {"resources": [{"uri": "doc://a/b", "name": "doc"}]}
        elif method == "tools/call" and params.get("name") == "start":
            result = {"resultType": "task", "taskId": "work"}
        elif method == "tasks/list":
            result = {"tasks": [{"taskId": "work"}]}
        elif method == "tasks/get":
            result = {"taskId": params["taskId"]}
        else:
            result = {"content": [{"type": "text", "text": self.path},
                                  {"type": "resource_link", "uri": "doc://a/b"}]}
        self.reply({"jsonrpc": "2.0", "id": j["id"], "result": result})


@contextlib.contextmanager
def running(work, base, exe=BIN):
    p = subprocess.Popen([exe, "serve", "--config", "config.toml"], cwd=work)
    try:
        for _ in range(100):
            assert p.poll() is None, "gateway exited"
            try:
                request(base, "/healthz")
                break
            except OSError:
                time.sleep(0.04)
        else:
            raise AssertionError("listener timeout")
        yield
    finally:
        p.terminate()
        p.wait(timeout=5)


def setup(work, upstream):
    m, u = port(), port()
    public = f"http://127.0.0.1:{m}"
    ui = f"http://[::1]:{u}"
    cfg = (ROOT / "examples/local.toml").read_text()
    cfg = cfg.replace("8080", str(m)).replace("8092", str(u)).replace("9000", str(upstream))
    cfg = cfg.replace('upstreams = ["local"]', 'upstreams = ["local","other"]')
    cfg = cfg.replace('[clients.demo]', 'credential = "static"\n[clients.demo]')
    cfg += f"""
[credentials.static]
type = "static"
token_file = "fixed.secret"

[credentials.service]
type = "oauth_static"
client_id = "local-service"
auth_url = "http://127.0.0.1:{upstream}/authorize"
token_url = "http://127.0.0.1:{upstream}/token"
scopes = ["read"]

[upstreams.other]
url = "http://127.0.0.1:{upstream}/other"
credential = "service"
protocol = "2026-07-28"

[endpoints.private]
path = "/private"
clients = ["demo"]
upstreams = ["local"]
"""
    (work / "config.toml").write_text(cfg)
    subprocess.run([BIN, "check", "--offline", "-c", "config.toml"], cwd=work, check=True)
    bad = work / "invalid.toml"
    bad.write_text(cfg.replace('clients = ["demo"]', 'clients = ["missing"]'))
    assert subprocess.run([BIN, "check", "--offline", "-c", bad], cwd=work).returncode != 0
    keys = {}
    for name in ["signing.key", "operator.token", "demo.secret", "fixed.secret", "vault.key"]:
        keys[name] = secrets.token_hex(32)
        (work / name).write_text(keys[name] + "\n")
    subprocess.run([BIN, "check", "-c", "config.toml"], cwd=work, check=True)
    return public, ui, keys


def admin_session(ui, keys):
    path = "/login"
    request(ui, path, 401, form={"token": "wrong"})
    h, _ = request(ui, path, 303, form={"token": keys["operator.token"]})
    return {"Cookie": h["set-cookie"].split(";")[0]}


def connect(ui, op):
    h, _ = request(ui, "/auth/start/service", 303, form={}, headers=op)
    params = url.parse_qs(url.urlsplit(h["location"]).query)
    assert params["code_challenge_method"] == ["S256"]
    callback = "/auth/callback/service?code=fixture&state=" + params["state"][0]
    request(ui, callback, 303, headers=op)
    v = Upstream.auth_requests[-1]["code_verifier"][0]
    assert params["code_challenge"] == [b64(hashlib.sha256(v.encode()).digest())]
    request(ui, callback, 502, headers=op)


def issue(mcp, ui, keys, op, *, invalid=False):
    args = dict(response_type="code", client_id=CLIENT, redirect_uri=REDIRECT, state="abc 1",
                resource=mcp + "/mcp", code_challenge_method="S256",
                code_challenge=b64(hashlib.sha256(VERIFIER.encode()).digest()))
    h, html = request(mcp, "/authorize?" + url.urlencode(args))
    browser = {"Cookie": h["set-cookie"].split(";")[0]}
    user_code = re.search(r"<code>([^<]+)</code>", html)[1]
    approval = {"code": user_code, "client_id": CLIENT, "endpoint": "default"}
    request(ui, "/approvals", 403, form=approval, headers={**op, "Origin": "https://invalid.test"})
    request(ui, "/approvals", 303, form=approval, headers=op)
    request(mcp, "/authorize/poll", headers=browser)
    h, _ = request(mcp, "/authorize/poll", 303, form={}, headers=browser)
    request(mcp, "/authorize/poll", 409, form={}, headers=browser)
    q = url.parse_qs(url.urlsplit(h["location"]).query)
    assert q["state"] == ["abc 1"] and q["iss"] == [mcp]
    form = dict(grant_type="authorization_code", code=q["code"][0], client_id=CLIENT,
                client_secret=keys["demo.secret"], redirect_uri=REDIRECT, code_verifier=VERIFIER)
    if invalid:
        request(mcp, "/token", 400, form={**form, "code_verifier": "b" * 48})
    else:
        _, data = request(mcp, "/token", form=form)
    request(mcp, "/token", 400, form=form)
    return None if invalid else json.loads(data)


def rpc(mcp, token, method, params=None, status=200, *, path="/mcp", extra=None):
    p = {"_meta": META, **(params or {})}
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "Mcp-Protocol-Version": V, "Mcp-Method": method,
               "Accept": "application/json, text/event-stream"}
    if method in ("tools/call", "prompts/get", "resources/read"):
        headers["Mcp-Name"] = p.get("name", p.get("uri"))
    j = {"method": method, "jsonrpc": "2.0", "id": 12, "params": p}
    _, data = request(mcp, path, status, headers={**headers, **(extra or {})}, body=json.dumps(j))
    return json.loads(data) if data else None


def subscription(mcp, token):
    target = "x-mcpgw:local/doc://a/b"
    args = {"_meta": META, "notifications": {"resourceSubscriptions": [target]}}
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "Mcp-Protocol-Version": V, "Mcp-Method": "subscriptions/listen",
               "Accept": "application/json, text/event-stream"}
    conn = http.client.HTTPConnection(url.urlsplit(mcp).netloc, timeout=5)
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 88, "method": "subscriptions/listen", "params": args})
        conn.request("POST", "/mcp", body, headers)
        r = conn.getresponse()
        assert r.status == 200 and r.headers["Content-Type"] == "text/event-stream"
        def frame():
            line = r.readline()
            assert line.startswith(b"data: "), line
            assert not r.readline().strip()
            return json.loads(line[6:])
        ack = frame()
        assert ack["method"] == "notifications/subscriptions/acknowledged"
        assert ack["params"]["notifications"] == args["notifications"]
        update = frame()
        assert update["params"]["uri"] == target and update["params"]["detail"] == "通知"
        headers["Mcp-Method"] = "notifications/cancelled"
        notification = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"_meta": META, "requestId": 88}}
        request(mcp, "/mcp", 202, body=json.dumps(notification), headers=headers)
        assert frame()["result"]["resultType"] == "complete"
    finally:
        conn.close()


def check_token(token, master):
    tag, payload, mac = token.split(".")
    prk = hmac.digest(b"", master.encode(), "sha256")
    key = hmac.digest(prk, b"mcpgw/v2/access-token\x01", "sha256")
    assert tag == "mg_at_v2" and mac == b64(hmac.digest(key, (tag + "." + payload).encode(), "sha256"))


def exercise(work, upstream):
    mcp, ui, keys = setup(work, upstream)
    with running(work, mcp):
        request(mcp, "/.well-known/oauth-authorization-server")
        request(mcp, "/.well-known/oauth-protected-resource/mcp")
        request(ui, "/.well-known/oauth-authorization-server", 401)
        request(mcp, "/mcp", 401)
        op = admin_session(ui, keys)
        connect(ui, op)
        issue(mcp, ui, keys, op, invalid=True)
        tokens = issue(mcp, ui, keys, op)
        token = tokens["access_token"]
        check_token(token, keys["signing.key"])
        rpc(mcp, token, "ping", status=401, path="/private")
        rpc(mcp, token + "x", "ping", status=401)
        rpc(mcp, token, "ping", status=400, extra={"Mcp-Method": "tools/list"})
        assert "tools" in rpc(mcp, token, "server/discover")["result"]["capabilities"]
        items = rpc(mcp, token, "tools/list")["result"]["tools"]
        assert [item["name"] for item in items] == [
            "local__echo__nested", "local__tail", "other__echo__nested", "other__tail"]
        assert rpc(mcp, token, "resources/list")["result"]["resources"][0]["uri"] == "x-mcpgw:local/doc://a/b"
        rpc(mcp, token, "tools/call", {"name": "local__tail"})
        assert Upstream.seen[-1][3] == "Bearer " + keys["fixed.secret"]
        args = {"name": "other__echo__nested"}
        result = rpc(mcp, token, "tools/call", args)["result"]
        assert result["content"][1]["uri"] == "x-mcpgw:other/doc://a/b"
        path, _, p, auth, name = Upstream.seen[-1]
        assert (path, name, p["name"], auth) == ("/other", "echo__nested", "echo__nested", "Bearer access-upstream")
        subscription(mcp, token)
        before = len(Upstream.seen)
        rpc(mcp, token, "tools/call", args, 400, extra={"Mcp-Name": "local__tail"})
        rpc(mcp, token, "tools/call", {"name": "missing__tail"}, 403)
        assert len(Upstream.seen) == before
        rpc(mcp, token, "tools/call", {"name": "local__start"})
        assert len(rpc(mcp, token, "tasks/list")["result"]["tasks"]) == 1
        second = issue(mcp, ui, keys, op)["access_token"]
        assert not rpc(mcp, second, "tasks/list")["result"]["tasks"]
        rpc(mcp, second, "tasks/get", {"taskId": "local__work"}, 403)
        form = dict(grant_type="refresh_token", client_id=CLIENT, client_secret=keys["demo.secret"],
                    refresh_token=tokens["refresh_token"])
        request(mcp, "/token", 400, form={**form, "resource": mcp + "/private"})
        token = json.loads(request(mcp, "/token", form=form)[1])["access_token"]
        rpc(mcp, token, "tasks/get", {"taskId": "local__work"})
    if reference := os.getenv("RUST_GATEWAY"):
        with running(work, mcp, reference):
            reply = rpc(mcp, token, "tools/call", args)
            assert reply["result"]["content"][0]["text"] == "/other"
    sealed = work / "vault/state.sealed"
    assert sealed.read_bytes().startswith(b"OBV1") and b"access-upstream" not in sealed.read_bytes()
    with running(work, mcp):
        rpc(mcp, token, "tools/call", args)
    cfg = work / "config.toml"
    cfg.write_text(cfg.read_text().replace("[clients.demo]", "[clients.demo]\nrevocation_epoch = 1"))
    with running(work, mcp):
        rpc(mcp, token, "ping", status=401)
    raw = sealed.read_bytes()
    sealed.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    assert subprocess.run([BIN, "check", "-c", "config.toml"], cwd=work).returncode != 0


if __name__ == "__main__":
    os.umask(0o077)
    os.environ.pop("CREDENTIALS_DIRECTORY", None)
    with tempfile.TemporaryDirectory() as d, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as mock:
        threading.Thread(target=mock.serve_forever, daemon=True).start()
        try:
            exercise(pathlib.Path(d), mock.server_port)
        finally:
            mock.shutdown()
    print("Gateway E2E passed")
