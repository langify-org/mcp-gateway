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
import random
from concurrent.futures import ThreadPoolExecutor
import secrets
import socket
import signal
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
    continue_tool = threading.Event()
    entered = threading.Event()
    resume = threading.Event()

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

    def do_GET(self):
        assert self.path == "/.well-known/oauth-authorization-server"
        base = f"http://127.0.0.1:{self.server.server_port}"
        self.reply({"issuer": base, "authorization_endpoint": base + "/authorize",
                    "registration_endpoint": base + "/register", "token_endpoint": base + "/token"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/register":
            assert json.loads(body)["token_endpoint_auth_method"] == "none"
            self.reply({"client_id": "registered"}, 201)
            return
        if self.path == "/token":
            fields = url.parse_qs(body.decode())
            self.auth_requests.append(fields)
            self.reply({"access_token": "access-upstream", "refresh_token": "refresh-upstream",
                        "token_type": "Bearer", "expires_in": 3600})
            return
        j = json.loads(body)
        assert j["jsonrpc"] == "2.0"
        method = j["method"]
        params = j.get("params", {})
        auth = self.headers.get("Authorization")
        self.seen.append((self.path, method, params, auth, self.headers.get("Mcp-Name")))
        if self.path == "/old":
            if method == "server/discover":
                self.reply({"jsonrpc": "2.0", "id": j["id"], "error": {"code": -32601, "message": "legacy"}})
                return
            if method == "initialize":
                self.reply({"jsonrpc": "2.0", "id": j["id"], "result": {
                    "protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}},
                    headers={"Mcp-Session-Id": "test-session"})
                return
            assert self.headers.get("Mcp-Session-Id") == "test-session"
            if method == "notifications/initialized":
                assert "id" not in j
                self.reply({}, 202)
                return
            assert self.headers.get("Mcp-Method") is None and "_meta" not in params
        if method == "tools/call" and params["name"] in ("fail", "mixed", "scaled"):
            reply = {"jsonrpc": "2.0", "id": j["id"],
                     "error": {"code": -32602, "message": "bad input", "data": None}}
            if params["name"] == "mixed":
                reply["result"] = None
            if params["name"] == "scaled":
                reply["error"]["code"] = -32602.0
            self.reply(reply)
            return
        if method == "tools/call" and params["name"] == "blocked":
            self.entered.set()
            self.resume.wait(timeout=4)
            return
        if method == "tools/call" and params["name"] == "stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            def emit(msg):
                self.wfile.write(("data: " + json.dumps({"jsonrpc": "2.0", **msg}) + "\n\n").encode())
                self.wfile.flush()
            for progress in ("unexpected", "test-progress"):
                emit({"method": "notifications/progress", "params": {"progressToken": progress, "progress": 5}})
            if self.continue_tool.wait(timeout=3):
                emit({"id": j["id"], "result": {"content": [{"type": "resource_link", "uri": "doc://final"}]}})
            return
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
            time.sleep(.1)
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
        elif method == "tools/call" and params.get("name") == "ask":
            result = {"resultType": "input_required", "ttlMs": 10, "cacheScope": "public"}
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
def running(work, base, exe=BIN, shutdown=signal.SIGTERM):
    p = subprocess.Popen([exe, "serve", "--config", "config.toml"], cwd=work)
    try:
        for _ in range(100):
            assert p.poll() is None, ("gateway exited", p.returncode)
            try:
                request(base, "/healthz")
                break
            except OSError as err:
                last_error = err
                time.sleep(0.04)
        else:
            raise AssertionError((base, "listener timeout", repr(last_error)))
        yield
    finally:
        if p.poll() is None:
            p.send_signal(shutdown)
            try:
                assert p.wait(timeout=12) == 0
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()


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
    for change in [
        cfg.replace('clients = ["demo"]', 'clients = ["missing"]'),
        cfg.replace("[::1]", "127.0.0.1"),
        cfg.replace(REDIRECT, REDIRECT + "?code=reserved"),
        cfg.replace(REDIRECT, REDIRECT + "/../invalid"),
        cfg.replace("[server]", "[server]\nmax_concurrent_streams = 1"),
        cfg.replace('[upstreams.local]', '[upstreams.local]\nextra_headers = { X-Api-Key = "oops" }'),
    ]:
        bad.write_text(change)
        assert subprocess.run([BIN, "check", "--offline", "-c", bad], cwd=work, capture_output=True).returncode != 0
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


def begin(mcp):
    args = dict(response_type="code", client_id=CLIENT, redirect_uri=REDIRECT, state="abc 1",
                resource=mcp + "/mcp", code_challenge_method="S256",
                code_challenge=b64(hashlib.sha256(VERIFIER.encode()).digest()))
    h, _ = request(mcp, "/authorize?" + url.urlencode(args), 303)
    target = h["location"]
    assert target.startswith("/authorize/poll?f=mg_flow_v1.")
    browser = {"Cookie": h["set-cookie"].split(";")[0]}
    request(mcp, target, 403)
    reply, html = request(mcp, target, headers=browser)
    assert "http:" in reply["Content-Security-Policy"]
    code = re.search(r"<code>([^<]+)</code>", html)[1]
    return target, browser, code


def issue(mcp, ui, keys, op, *, invalid=False):
    target, browser, user_code = begin(mcp)
    poll = dict(f=url.parse_qs(url.urlsplit(target).query)["f"][0], action="continue")
    approval = {"code": user_code, "client_id": CLIENT, "endpoint": "default"}
    request(ui, "/approvals", 403, form=approval, headers={**op, "Origin": "https://invalid.test"})
    request(ui, "/approvals", 303, form=approval, headers=op)
    request(mcp, target, headers=browser)
    h, _ = request(mcp, "/authorize/poll", 303, form=poll, headers=browser)
    request(mcp, "/authorize/poll", 409, form=poll, headers=browser)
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


def rpc_boundary(mcp, token):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "Mcp-Protocol-Version": V, "Mcp-Method": "ping"}
    ping = {"jsonrpc": "2.0", "method": "ping", "params": {"_meta": META}}

    def send(status, **fields):
        _, body = request(mcp, "/mcp", status, headers=headers, body=json.dumps({**ping, **fields}))
        return json.loads(body) if body else None

    assert send(202) is None
    assert send(200, id="01") == {"jsonrpc": "2.0", "id": "01", "result": {}}
    for bad in ({"id": None}, {"id": True}, {"id": 1.0}, {"id": 1.5}, {"params": []}, {"result": None}):
        assert send(400, **bad)["error"]["code"] == -32600
    failure = rpc(mcp, token, "tools/call", {"name": "local__fail"})
    assert failure == {"jsonrpc": "2.0", "id": 12,
                       "error": {"code": -32602, "message": "bad input", "data": None}}
    for invalid in ("local__mixed", "local__scaled"):
        rejected = rpc(mcp, token, "tools/call", {"name": invalid}, status=502)
        assert rejected["id"] == 12 and rejected["error"]["code"] == -32002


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
        # After the upstream drops, the next frame is an invalidation, never a second ack.
        recovery = frame()
        assert recovery["method"] == "notifications/resources/updated"
        assert recovery["params"]["uri"] == target and "detail" not in recovery["params"]
        assert frame()["params"]["detail"] == "通知"
        headers["Mcp-Method"] = "notifications/cancelled"
        notification = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"_meta": META, "requestId": 88}}
        request(mcp, "/mcp", 202, body=json.dumps(notification), headers=headers)
        assert frame()["result"]["resultType"] == "complete"
    finally:
        conn.close()


def progress_rpc(mcp, token):
    params = {"_meta": {**META, "progressToken": "test-progress"}, "name": "local__stream"}
    body = json.dumps({"jsonrpc": "2.0", "id": 98, "method": "tools/call", "params": params})
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "Mcp-Protocol-Version": V, "Mcp-Method": "tools/call", "Mcp-Name": params["name"],
               "Accept": "application/json, text/event-stream"}
    conn = http.client.HTTPConnection(url.urlsplit(mcp).netloc, timeout=5)
    try:
        conn.request("POST", "/mcp", body, headers)
        r = conn.getresponse()
        assert r.status == 200 and r.headers["Content-Type"] == "text/event-stream"
        assert json.loads(r.readline()[6:])["params"]["progressToken"] == "test-progress"
        assert not r.readline().strip()
        # No final result is available to the gateway until we received the progress event.
        Upstream.continue_tool.set()
        final = json.loads(r.readline()[6:])
        assert final["id"] == 98 and final["result"]["content"][0]["uri"] == "x-mcpgw:local/doc://final"
    finally:
        conn.close()


def cancel_rpc(mcp, token):
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(rpc, mcp, token, "tools/call", {"name": "local__blocked"})
        try:
            assert Upstream.entered.wait(timeout=3)
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
                       "Mcp-Protocol-Version": V, "Mcp-Method": "notifications/cancelled"}
            body = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"_meta": META, "requestId": 12}}
            request(mcp, "/mcp", 202, body=json.dumps(body), headers=headers)
            assert pending.result(timeout=2)["error"]["code"] == -32800
        finally:
            Upstream.resume.set()


def generated_calls(mcp, token):
    """A fixed seed, increasing lengths and the unqualified name identify each case."""
    rng = random.Random(int(os.getenv("GATEWAY_SEED", "20260728")))
    oracle = {}
    for n in range(1, 33):
        name = rng.choice(["_", "__", "echo__", "a___b__"]) + "".join(
            rng.choices("_-0123456789abcdefghijklmnopqrstuvwxyz", k=n))
        full = "local__" + name
        result = rpc(mcp, token, "tools/call", {"name": full})["result"]
        path, _, sent, _, mirrored = Upstream.seen[-1]
        assert sent["name"] == mirrored == name, (n, name)
        oracle[full] = (path, result["content"])
    return oracle


def check_token(token, master):
    tag, payload, mac = token.split(".")
    prk = hmac.digest(b"", master.encode(), "sha256")
    key = hmac.digest(prk, b"mcpgw/v2/access-token\x01", "sha256")
    assert tag == "mg_at_v2" and mac == b64(hmac.digest(key, (tag + "." + payload).encode(), "sha256"))


def legacy_and_dcr(work, cfg, upstream, mcp, ui, keys, token):
    original = cfg.read_text()
    extra = f"""
[credentials.dynamic]
type = "oauth_dcr"
auth_server = "http://127.0.0.1:{upstream}"

[upstreams.old]
url = "http://127.0.0.1:{upstream}/old"
credential = "dynamic"
protocol = "auto"
"""
    cfg.write_text(original.replace('["local","other"]', '["local","other","old"]') + extra)
    with running(work, mcp):
        op = admin_session(ui, keys)
        h, _ = request(ui, "/auth/start/dynamic", 303, headers=op, form={})
        q = url.parse_qs(url.urlsplit(h["location"]).query)
        assert q["client_id"] == ["registered"]
        request(ui, "/auth/callback/dynamic?code=demo&state=" + q["state"][0], 303, headers=op)
        args = {"name": "old__echo__nested"}
        assert rpc(mcp, token, "tools/call", args)["result"]["content"][0]["text"] == "/old"
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        initialize = {"method": "initialize", "jsonrpc": "2.0", "id": 4,
                      "params": {"protocolVersion": "2025-11-25", "capabilities": {}}}
        h, body = request(mcp, "/mcp", headers=headers, body=json.dumps(initialize))
        assert "Mcp-Session-Id" not in h
        assert json.loads(body)["result"]["protocolVersion"] == "2025-11-25"
        headers["Mcp-Protocol-Version"] = "2025-11-25"
        call = {"method": "tools/call", "jsonrpc": "2.0", "id": 5, "params": args}
        _, body = request(mcp, "/mcp", headers=headers, body=json.dumps(call))
        assert json.loads(body)["result"]["content"][0]["text"] == "/old"
        request(ui, "/auth/revoke/dynamic", 303, headers=op, form={})
        rpc(mcp, token, "tools/call", args, 502)
    cfg.write_text(original)


def exercise(work, upstream):
    mcp, ui, keys = setup(work, upstream)
    for n in range(int(os.getenv("GATEWAY_RESTARTS", "2"))):
        shutdown = signal.SIGTERM if n % 2 else signal.SIGINT
        with running(work, mcp, shutdown=shutdown):
            request(ui, "/healthz")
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
        rpc_boundary(mcp, token)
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
        transient = rpc(mcp, token, "tools/call", {"name": "local__ask"})["result"]
        assert "ttlMs" not in transient and "cacheScope" not in transient
        subscription(mcp, token)
        progress_rpc(mcp, token)
        cancel_rpc(mcp, token)
        observed = generated_calls(mcp, token)
        target, browser, code = begin(mcp)
        other_target, other_browser, _ = begin(mcp)
        request(mcp, target, 403, headers=other_browser)
        combined = {"Cookie": browser["Cookie"] + "; " + other_browser["Cookie"]}
        request(mcp, other_target, headers=combined)
        request(mcp, target, headers=combined)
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
            _, html = request(mcp, target, headers=browser)
            assert code in html, "Rust and Lean displayed different approval codes"
            assert generated_calls(mcp, token) == observed
            reply = rpc(mcp, token, "tools/call", args)
            assert reply["result"]["content"][0]["text"] == "/other"
    sealed = work / "vault/state.sealed"
    assert sealed.read_bytes().startswith(b"OBV1") and b"access-upstream" not in sealed.read_bytes()
    with running(work, mcp):
        rpc(mcp, token, "tools/call", args)
    previous = work / "previous.key"
    (work / "signing.key").rename(previous)
    (work / "signing.key").write_text(secrets.token_hex(32))
    config = work / "config.toml"
    config.write_text(config.read_text().replace("[mcp]", '[mcp]\nprevious_signing_key_file = "previous.key"'))
    cfg = work / "config.toml"
    legacy_and_dcr(work, cfg, upstream, mcp, ui, keys, token)
    cfg.write_text(cfg.read_text().replace("[clients.demo]", "[clients.demo]\nrevocation_epoch = 1"))
    with running(work, mcp):
        rpc(mcp, token, "ping", status=401)
    raw = sealed.read_bytes()
    sealed.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    invalid = subprocess.run([BIN, "check", "-c", "config.toml"], cwd=work, capture_output=True)
    assert invalid.returncode == 1 and b"cannot authenticate vault" in invalid.stderr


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
