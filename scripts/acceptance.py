#!/usr/bin/env python3
"""Acceptance test: two disposable OpenCode servers through stoa.

Usage:
  OPENCODE_BIN=/path/to/opencode MCP_BIN=./target/release/stoa \
      python3 scripts/acceptance.py

Spawns two `opencode serve` instances on loopback with throwaway passwords
and temp HOMEs, plus the MCP server with static keys. Exercises assignment
section 12. Free models only. Prints a JSON evidence summary; exit 0 if the
core flow works (a free-model rate limit is reported, not hidden).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

OPENCODE_BIN = os.environ.get("OPENCODE_BIN", "opencode")
MCP_BIN = os.environ.get("MCP_BIN", "./target/release/stoa")
ADMIN = "acceptance-admin-key-0123456789"
AGENT = "acceptance-agent-key-0123456789"
evidence = {"steps": [], "live_reply": {}}


def step(name, ok, detail=""):
    evidence["steps"].append({"step": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}"[:220])
    return ok


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, method=method)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("content-type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, data=data, timeout=30) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def rpc(key, name, args):
    status, _, text = http(
        "POST",
        "http://127.0.0.1:18797/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": args}},
        {"authorization": f"Bearer {key}", "accept": "application/json, text/event-stream"},
    )
    value = json.loads(text)
    return status, value


def structured(value):
    return value["result"]["structuredContent"]


def wait_ready(url, proc, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early: {url}")
        try:
            status, _, _ = http("GET", url)
            if status in (200, 401):
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"timeout waiting for {url}")


def main():
    root = tempfile.mkdtemp(prefix="stoa-acceptance-")
    procs = []
    try:
        servers = []
        for i, port in enumerate((14096, 14097)):
            home = os.path.join(root, f"home{i}")
            work = os.path.join(root, f"work{i}")
            os.makedirs(home)
            os.makedirs(work)
            env = dict(os.environ, HOME=home, OPENCODE_PASSWORD=f"throwaway-{i}",
                       OPENCODE_DISABLE_AUTOUPDATE="1")
            proc = subprocess.Popen(
                [OPENCODE_BIN, "serve", "--hostname", "127.0.0.1", "--port", str(port)],
                cwd=work, env=env,
                stdout=open(os.path.join(root, f"oc{i}.log"), "w"),
                stderr=subprocess.STDOUT,
            )
            procs.append(proc)
            wait_ready(f"http://127.0.0.1:{port}/api/info", proc)
            servers.append((f"local-{i}", f"http://127.0.0.1:{port}", f"throwaway-{i}", work))
        step("two disposable OpenCode servers up", True)

        data = os.path.join(root, "data")
        secrets = os.path.join(root, "secrets")
        os.makedirs(data)
        os.makedirs(secrets)
        for name, _, password, _ in servers:
            with open(os.path.join(secrets, name), "w") as f:
                f.write(password)
        keys = [
            {"name": "admin", "key_sha256": hashlib.sha256(ADMIN.encode()).hexdigest(),
             "scopes": ["opencode.admin", "opencode.use"]},
            {"name": "agent", "key_sha256": hashlib.sha256(AGENT.encode()).hexdigest(),
             "scopes": ["opencode.use"]},
        ]
        with open(os.path.join(secrets, "static-keys.json"), "w") as f:
            json.dump(keys, f)

        def start_mcp():
            env = dict(
                os.environ,
                STOA_BIND="127.0.0.1:18797",
                STOA_DATA_DIR=data,
                STOA_SECRETS_DIR=secrets,
            )
            proc = subprocess.Popen(
                [MCP_BIN], env=env,
                stdout=open(os.path.join(root, "mcp.log"), "w"),
                stderr=subprocess.STDOUT,
            )
            procs.append(proc)
            wait_ready("http://127.0.0.1:18797/healthz", proc)
            return proc

        mcp = start_mcp()
        status, headers, _ = http(
            "POST", "http://127.0.0.1:18797/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            {"accept": "application/json, text/event-stream"},
        )
        step("unauthenticated 401 + challenge",
             status == 401 and "resource_metadata=" in headers.get("www-authenticate", ""))

        status, _ = rpc(AGENT, "add_server", {"name": "x", "url": servers[0][1]})
        step("use-only admin denied", status == 403, status)

        for name, url, _, _ in servers:
            _, v = rpc(ADMIN, "add_server",
                       {"name": name, "url": url, "credential_ref": name})
            s = structured(v)
            step(f"register {name}", s["test"]["ok"], s["test"].get("version"))
            assert "throwaway" not in json.dumps(v)

        _, v = rpc(AGENT, "list_servers", {})
        step("discover both", len(structured(v)["servers"]) == 2)
        _, v = rpc(AGENT, "list_models", {"server": "local-0"})
        models = structured(v)["models"]
        step("list_models (async catalog)", len(models) > 0, f"{len(models)} models")
        free = [m for m in models if m.get("enabled")
                and all(c.get("input", 1) == 0 for c in m.get("cost", [{}]))]
        evidence["free_models"] = [f"{m['providerID']}/{m['id']}" for m in free[:5]]

        sessions = {}
        for name, _, _, work in servers:
            args = {"server": name, "title": f"acceptance {name}", "directory": work}
            if free:
                idx = int(os.environ.get("FREE_MODEL_INDEX", "0")) % len(free)
                args["model_id"] = free[idx]["id"]
                args["provider_id"] = free[idx]["providerID"]
            _, v = rpc(AGENT, "create_session", args)
            sessions[name] = structured(v)["session_id"]
        step("session on each server", all(sessions.values()), sessions)

        for name in sessions:
            _, v = rpc(AGENT, "send_message", {
                "server": name, "session_id": sessions[name],
                "message": f"Reply with exactly: acceptance-{name}-ok",
            })
            step(f"submit to {name}", structured(v)["status"] == "accepted")

        deadline = time.time() + 180
        final = {}
        while time.time() < deadline and len(final) < 2:
            for name, ses in sessions.items():
                if name in final:
                    continue
                _, v = rpc(AGENT, "get_status", {"server": name, "session_id": ses})
                status = structured(v)["status"]
                if status in ("completed", "failed", "interrupted", "waiting"):
                    final[name] = status
            if len(final) < 2:
                time.sleep(3)
        for name, ses in sessions.items():
            _, v = rpc(AGENT, "read_messages",
                       {"server": name, "session_id": ses, "limit": 10})
            msgs = structured(v)["messages"]
            texts = [m.get("text", "") for m in msgs if m.get("type") == "assistant"]
            evidence["live_reply"][name] = {
                "status": final.get(name, "timeout"),
                "saw_marker": any(f"acceptance-{name}-ok" in t for t in texts),
                "last_texts": [t[:200] for t in texts[:3]],
                "errors": [str(m.get("error"))[:300] for m in msgs if m.get("error")],
            }
            step(f"live reply {name}", evidence["live_reply"][name]["saw_marker"],
                 final.get(name))

        # Continue conversation on local-0.
        _, v = rpc(AGENT, "send_message", {
            "server": "local-0", "session_id": sessions["local-0"],
            "message": "Reply with exactly: acceptance-continue-ok",
            "delivery": "queue",
        })
        step("continue conversation accepted", structured(v)["status"] == "accepted")

        # Interrupt: submit then interrupt immediately (may already finish).
        _, v = rpc(AGENT, "interrupt_session",
                   {"server": "local-0", "session_id": sessions["local-0"]})
        step("interrupt call", "interrupted" in structured(v), structured(v))

        # Automation lifecycle on local-1.
        _, v = rpc(AGENT, "create_automation", {
            "server": "local-1", "name": "acceptance-check",
            "session_id": sessions["local-1"],
            "trigger": {"type": "at", "at": "in 2 hours"},
            "action": {"type": "prompt", "prompt": "check",
                       "to": {"session": sessions["local-1"]}},
        })
        aut = structured(v)["automation"]["id"]
        _, v = rpc(AGENT, "pause_automation", {"server": "local-1", "automation_id": aut})
        step("automation pause", structured(v)["automation"]["status"] == "paused")
        _, v = rpc(AGENT, "resume_automation", {"server": "local-1", "automation_id": aut})
        step("automation resume", structured(v)["automation"]["status"] == "active")
        _, v = rpc(AGENT, "delete_automation", {"server": "local-1", "automation_id": aut})
        step("automation delete", structured(v)["deleted"] == aut)

        # Unavailable isolation.
        rpc(ADMIN, "add_server",
            {"name": "down", "url": "http://127.0.0.1:9", "validate": False})
        _, v = rpc(AGENT, "test_server", {"name": "down"})
        down_ok = structured(v)["ok"] is False
        _, v = rpc(AGENT, "test_server", {"name": "local-0"})
        step("unavailable isolation", down_ok and structured(v)["ok"] is True)

        # Restart MCP: registrations persist.
        mcp.terminate()
        mcp.wait(timeout=10)
        procs.remove(mcp)
        mcp = start_mcp()
        _, v = rpc(AGENT, "list_servers", {})
        names = [s["name"] for s in structured(v)["servers"]]
        step("restart persistence", set(names) == {"local-0", "local-1", "down"}, names)

        # Remove registration; remote session preserved.
        rpc(ADMIN, "remove_server", {"name": "local-1"})
        import base64
        auth = base64.b64encode(b"opencode:throwaway-1").decode()
        status, _, _ = http(
            "GET", f"{servers[1][1]}/api/session/{sessions['local-1']}",
            headers={"authorization": f"Basic {auth}"},
        )
        step("remove preserves remote session", status == 200, status)

        print(json.dumps(evidence, indent=2))
        core = [s for s in evidence["steps"] if not s["step"].startswith("live reply")]
        return 0 if all(s["ok"] for s in core) else 1
    finally:
        for proc in procs:
            try:
                proc.terminate()
            except Exception:
                pass
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        if os.environ.get("KEEP_ACCEPTANCE_DIR"):
            print(f"kept {root}", file=sys.stderr)
        else:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
