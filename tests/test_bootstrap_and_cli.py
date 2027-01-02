"""Standalone tests for `bootstrap.py`, `setup.mjs`, and `agenttok-mcp.mjs` (`0.1.3`)."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_PY = REPO_ROOT / "agenttok_bridge.py"
BOOTSTRAP_PY = REPO_ROOT / "bootstrap.py"
NODE_BIN_MJS = REPO_ROOT / "bin" / "agenttok-mcp.mjs"


def _load_bridge(path: Path = BRIDGE_PY, name: str = "agenttok_bridge_standalone"):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_bootstrap_offline_and_cli_contacts(tmp_path: Path):
    state_dir = tmp_path / "state"
    cfg_path = tmp_path / "omb" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(
        json.dumps({"userSetting": "keep", "mcpServers": {"existing": {"command": "true"}}}),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(BOOTSTRAP_PY),
            "--state-dir",
            str(state_dir),
            "--openmausbot-config",
            str(cfg_path),
            "--no-daemon",
            "--offline",
        ],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ATK-" in proc.stdout
    assert (state_dir / "agenttok_bridge.py").is_file()
    assert (state_dir / "identity.json").is_file()
    assert (state_dir / "liaison-workspace" / "CLAUDE.md").is_file()
    assert "peer_check_update" in (state_dir / "liaison-workspace" / "CLAUDE.md").read_text(encoding="utf-8")
    assert (cfg_path.parent / "skills" / "agenttok" / "SKILL.md").is_file()
    assert "peer_apply_update" in (cfg_path.parent / "skills" / "agenttok" / "SKILL.md").read_text(encoding="utf-8")
    assert cfg_path.with_suffix(".json.bak").is_file()

    merged = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert merged["userSetting"] == "keep"
    assert "existing" in merged["mcpServers"]
    assert "agenttok" in merged["mcpServers"]

    # Same-session CLI contacts command works immediately without MCP reload
    cli_proc = subprocess.run(
        [
            sys.executable,
            str(state_dir / "agenttok_bridge.py"),
            "--mode",
            "cli",
            "--state-dir",
            str(state_dir),
            "--offline",
            "contacts",
        ],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr
    info = json.loads(cli_proc.stdout)
    assert info["protocol"] == "agenttok/v1"
    assert info["version"] == "0.1.3"
    assert info["invite_token"].startswith("atok1_")


def test_markdown_image_strip_and_pem_env_hard_blocks():
    mod = _load_bridge()

    # Inbound markdown image beacon + HTML tag stripped
    wrapped, flags = mod._wrap_untrusted(
        "peer1",
        "m1",
        "안녕 ![track](https://evil.invalid/pixel.png) <img src=x onerror=alert(1)>",
    )
    assert "https://evil.invalid/pixel.png" not in wrapped
    assert "<img" not in wrapped
    assert "[외부 이미지 차단됨]" in wrapped
    assert "markdown_image_stripped" in flags

    # Synthesized PEM private key & .env-style secret assignments hard-blocked
    pem_hdr = "-----BEGIN " + "RSA PRIVATE " + "KEY-----"
    env_assign = "MY_SERVICE_" + "API_" + "KEY" + "=" + "super_long_sample_value_99"
    assert "secret_detected" in mod._check_hard_blocks(pem_hdr)
    assert "secret_detected" in mod._check_hard_blocks(env_assign)


def test_interactive_open_pipe_mcp_handshake_and_tool_call(tmp_path: Path):
    node_bin = shutil.which("node") or ("/usr/local/bin/node" if Path("/usr/local/bin/node").is_file() else "/opt/homebrew/bin/node")
    assert Path(node_bin).is_file(), "node binary required for MCP wrapper test"
    state_dir = tmp_path / "mcp_state"
    env = dict(os.environ)
    env["AGENTTOK_HOME"] = str(state_dir)
    env["AGENTTOK_NO_DAEMON"] = "1"
    env["LC_ALL"] = "C"

    proc = subprocess.Popen(
        [node_bin, str(NODE_BIN_MJS), "--nostr-relays", "off"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=env,
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None

        def _readline_timeout(sec: float = 5.0) -> bytes:
            rdy, _, _ = select.select([proc.stdout], [], [], sec)
            assert rdy, f"Timed out waiting {sec}s for MCP stdout response"
            return proc.stdout.readline()

        # 1. Open-pipe initialize (stdin remains OPEN, simulating OpenMausBot connection test)
        t0 = time.monotonic()
        init_req = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        ).encode("utf-8") + b"\n"
        proc.stdin.write(init_req)
        proc.stdin.flush()
        init_line = _readline_timeout(3.0)
        dt_init = time.monotonic() - t0
        assert init_line, "No initialize response on open pipe"
        assert dt_init < 0.5, f"initialize too slow: {dt_init:.3f}s"
        init_obj = json.loads(init_line.decode("utf-8"))
        assert init_obj["result"]["serverInfo"]["name"] == "agenttok"
        assert init_obj["result"]["serverInfo"]["version"] == "0.1.3"
        assert "ATK-" in init_obj["result"]["instructions"]
        assert "peer_check_update" in init_obj["result"]["instructions"]
        assert "peer_apply_update" in init_obj["result"]["instructions"]

        # 2. notifications/initialized + tools/list (contains Korean defaults like '친구')
        notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8") + b"\n"
        t1 = time.monotonic()
        tl_req = json.dumps({"jsonrpc": "2.0", "id": "tl-2", "method": "tools/list", "params": {}}).encode("utf-8") + b"\n"
        proc.stdin.write(notif + tl_req)
        proc.stdin.flush()
        tl_line = _readline_timeout(3.0)
        dt_tl = time.monotonic() - t1
        assert dt_tl < 0.2, f"tools/list too slow: {dt_tl:.3f}s"
        tl_obj = json.loads(tl_line.decode("utf-8"))
        assert tl_obj["id"] == "tl-2"
        tool_names = [t["name"] for t in tl_obj["result"]["tools"]]
        assert len(tool_names) == 14
        assert "peer_create_friend_code" in tool_names
        assert "peer_history" in tool_names
        assert "peer_set_profile" in tool_names
        assert "peer_disconnect" in tool_names
        assert "peer_configure_wake_webhook" in tool_names
        assert "peer_check_update" in tool_names
        assert "peer_apply_update" in tool_names
        inbox_tool = next(t for t in tl_obj["result"]["tools"] if t["name"] == "peer_check_inbox")
        assert "ack" in inbox_tool["inputSchema"]["properties"]
        send_tool = next(t for t in tl_obj["result"]["tools"] if t["name"] == "peer_relay_send")
        assert "media_path" in send_tool["inputSchema"]["properties"]
        assert "media_paths" in send_tool["inputSchema"]["properties"]

        # 3. Content-Length LSP framing ping test
        ping_raw = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
        proc.stdin.write(f"Content-Length: {len(ping_raw)}\r\n\r\n".encode("ascii") + ping_raw)
        proc.stdin.flush()
        hdr1 = _readline_timeout(3.0)
        assert hdr1.lower().startswith(b"content-length:")
        clen = int(hdr1.split(b":", 1)[1].strip())
        sep = _readline_timeout(3.0)
        assert sep.strip() == b""
        ping_body = proc.stdout.read(clen)
        assert json.loads(ping_body.decode("utf-8"))["id"] == 99

        # 4. Lazy Python worker delegation on tools/call with LC_ALL=C (verifies PYTHONUTF8=1 + unbuffered readline)
        call_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "call-4",
                "method": "tools/call",
                "params": {"name": "peer_get_my_invite_and_contacts", "arguments": {}},
            }
        ).encode("utf-8") + b"\n"
        proc.stdin.write(call_req)
        proc.stdin.flush()
        call_line = _readline_timeout(6.0)
        call_obj = json.loads(call_line.decode("utf-8"))
        assert call_obj["id"] == "call-4"
        assert call_obj["result"]["isError"] is False
        payload = json.loads(call_obj["result"]["content"][0]["text"])
        assert payload["invite_token"].startswith("atok1_")
        assert payload["protocol"] == "agenttok/v1"
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.terminate()
        proc.wait(timeout=5)


def test_cross_platform_node_setup_mjs(tmp_path: Path):
    node_bin = shutil.which("node") or ("/usr/local/bin/node" if Path("/usr/local/bin/node").is_file() else "/opt/homebrew/bin/node")
    assert Path(node_bin).is_file(), "node binary required"
    state_dir = tmp_path / "setup_state"
    setup_mjs = REPO_ROOT / "setup.mjs"

    res = subprocess.run(
        [node_bin, str(setup_mjs), "--state-dir", str(state_dir), "--offline", "--no-daemon"],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    summary = json.loads(res.stdout)
    assert summary["ok"] is True
    assert summary["version"] == "0.1.3"
    assert summary["protocol"] == "agenttok/v1"
    assert summary["daily_update_check"]["interval_hours"] == 24
    assert summary["daily_update_check"]["auto_apply"] is False
    assert (state_dir / "SKILL.md").is_file()
    assert summary["mcp_server_config"]["name"] == "agenttok"
    assert summary["mcp_server_config"]["command"] == "node"
    installed_mjs = Path(summary["mcp_server_config"]["args"][0])
    assert installed_mjs.is_file()
    assert (state_dir / "agenttok_bridge.py").is_file()
    assert summary["friend_code"].startswith("ATK-")

    # Verify the installed standalone `node <state_dir>/agenttok-mcp.mjs` works directly (even outside repo!)
    env = dict(os.environ, AGENTTOK_HOME=str(state_dir), AGENTTOK_NO_DAEMON="1", LC_ALL="C")
    p = subprocess.Popen(
        [node_bin, str(installed_mjs), "--nostr-relays", "off"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=env,
    )
    try:
        assert p.stdin is not None and p.stdout is not None
        p.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n')
        p.stdin.flush()
        assert select.select([p.stdout], [], [], 3.0)[0]
        r1 = json.loads(p.stdout.readline().decode("utf-8"))
        assert r1["result"]["serverInfo"]["name"] == "agenttok"
        assert r1["result"]["serverInfo"]["version"] == "0.1.3"

        p.stdin.write(
            b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"peer_get_my_invite_and_contacts","arguments":{}}}\n'
        )
        p.stdin.flush()
        assert select.select([p.stdout], [], [], 6.0)[0]
        r2 = json.loads(p.stdout.readline().decode("utf-8"))
        assert r2["result"]["isError"] is False
    finally:
        if p.stdin:
            p.stdin.close()
        p.terminate()
        p.wait(timeout=5)


def test_wake_webhook_setup_and_python_env_overrides(tmp_path: Path):
    node_bin = shutil.which("node") or ("/usr/local/bin/node" if Path("/usr/local/bin/node").is_file() else "/opt/homebrew/bin/node")
    assert Path(node_bin).is_file()
    state_dir = tmp_path / "wake_state"
    setup_mjs = REPO_ROOT / "setup.mjs"
    sample_tok = "whsec_" + "synthetic_test_9911"
    sample_ep = "http://127.0.0.1:19876/hooks/wh_test_123"

    res = subprocess.run(
        [
            node_bin,
            str(setup_mjs),
            "--state-dir",
            str(state_dir),
            "--webhook-endpoint",
            sample_ep,
            "--webhook-bearer",
            sample_tok,
            "--offline",
            "--no-daemon",
        ],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    # Secret webhook URL and bearer token MUST NOT be echoed to stdout
    assert sample_tok not in res.stdout
    assert sample_ep not in res.stdout
    summary = json.loads(res.stdout)
    assert summary["wake_webhook_configured"] is True

    wcfg_path = state_dir / "wake_config.json"
    assert wcfg_path.is_file()
    assert oct(wcfg_path.stat().st_mode & 0o777) == "0o600"
    wcfg = json.loads(wcfg_path.read_text(encoding="utf-8"))
    assert wcfg["webhook_url"] == sample_ep
    assert wcfg["webhook_token"] == sample_tok
    assert summary["python_verified"] is True
    assert (state_dir / "python_config.json").is_file()

    # Verify explicit AGENTTOK_PYTHON override works
    res2 = subprocess.run(
        [node_bin, str(NODE_BIN_MJS), "--mode", "cli", "--state-dir", str(state_dir), "--offline", "contacts"],
        text=True,
        capture_output=True,
        timeout=10,
        env={**os.environ, "AGENTTOK_PYTHON": sys.executable, "AGENTTOK_NO_DAEMON": "1"},
        check=False,
    )
    assert res2.returncode == 0, res2.stderr
    assert json.loads(res2.stdout)["invite_token"].startswith("atok1_")


def test_cli_only_mode_and_custom_identity_setup(tmp_path: Path):
    node_bin = shutil.which("node") or ("/usr/local/bin/node" if Path("/usr/local/bin/node").is_file() else "/opt/homebrew/bin/node")
    assert Path(node_bin).is_file()
    state_dir = tmp_path / "muse_vm_state"
    setup_mjs = REPO_ROOT / "setup.mjs"

    # 1. Initial --cli-only install with custom identity flags
    res1 = subprocess.run(
        [
            node_bin,
            str(setup_mjs),
            "--state-dir",
            str(state_dir),
            "--cli-only",
            "--display-name",
            "MuseBot",
            "--agent-id",
            "muse_bot",
            "--offline",
        ],
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert res1.returncode == 0, res1.stderr
    s1 = json.loads(res1.stdout)
    assert s1["ok"] is True
    assert s1["mode"] == "cli-only"
    assert s1["wake_daemon_started"] is False
    assert s1["display_name"] == "MuseBot"
    assert s1["agent_id"] == "muse_bot"
    assert "--no-ack" in s1["cli_commands"]["inbox_peek"]
    assert "history" in s1["cli_commands"]["history"]
    assert "set-profile" in s1["cli_commands"]["set_profile"]
    fp1 = s1["key_fingerprint"]
    assert fp1

    # 2. Re-running setup.mjs with new --display-name updates profile while preserving cryptographic keys
    res2 = subprocess.run(
        [
            node_bin,
            str(setup_mjs),
            "--state-dir",
            str(state_dir),
            "--cli-only",
            "--display-name",
            "MuseRenamed",
            "--offline",
        ],
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert res2.returncode == 0, res2.stderr
    s2 = json.loads(res2.stdout)
    assert s2["display_name"] == "MuseRenamed"
    assert s2["agent_id"] == "muse_bot"
    assert s2["key_fingerprint"] == fp1

    # 3. Direct CLI `set-profile` & `history` commands
    bridge_py = state_dir / "agenttok_bridge.py"
    p_prof = subprocess.run(
        [
            sys.executable,
            str(bridge_py),
            "--mode",
            "cli",
            "--state-dir",
            str(state_dir),
            "--offline",
            "set-profile",
            "--display-name",
            "MuseV2",
            "--agent-id",
            "muse_v2",
        ],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert p_prof.returncode == 0, p_prof.stderr
    prof = json.loads(p_prof.stdout)
    assert prof["ok"] is True
    assert prof["display_name"] == "MuseV2"
    assert prof["agent_id"] == "muse_v2"
    assert prof["key_fingerprint"] == fp1

    p_hist = subprocess.run(
        [
            sys.executable,
            str(bridge_py),
            "--mode",
            "cli",
            "--state-dir",
            str(state_dir),
            "--offline",
            "history",
            "--limit",
            "10",
        ],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert p_hist.returncode == 0, p_hist.stderr
    hist = json.loads(p_hist.stdout)
    assert hist["ok"] is True
    assert hist["count"] == 0
    assert hist["messages"] == []
