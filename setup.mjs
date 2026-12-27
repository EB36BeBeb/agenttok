#!/usr/bin/env node
/**
 * Cross-platform (Windows / macOS / Linux) 1-step installer, wake-webhook wirer,
 * and invite-code initializer for AgentTok E2EE Liaison (0.1.3, protocol agenttok/v1).
 *
 * - Registers MCP server `agenttok` with `command: "node"` (native `node.exe` on Windows, `node` on macOS/Linux)
 * - Default state dir `~/.agenttok/` (env: `AGENTTOK_HOME` / `AGENTTOK_STATE_DIR`)
 * - Python override env: `AGENTTOK_PYTHON`
 * - Stores wake webhook credentials (`--webhook-endpoint` + `--webhook-bearer` or `--webhook-url`)
 *   in `0600` `wake_config.json` (never echoed to stdout!) and restarts `wake-daemon`.
 */

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_BASE_URL = "https://raw.githubusercontent.com/EB36BeBeb/agenttok/main";

function resolveDefaultStateDir() {
  for (const k of ["AGENTTOK_HOME", "AGENTTOK_STATE_DIR"]) {
    if (process.env[k] && process.env[k].trim()) return process.env[k].trim();
  }
  return path.join(os.homedir(), ".agenttok");
}

function parseArgs(argv) {
  const out = {
    baseUrl: process.env.AGENTTOK_BASE_URL || "",
    stateDir: resolveDefaultStateDir(),
    webhookUrl: process.env.AGENTTOK_WEBHOOK_URL || "",
    webhookEndpoint: process.env.AGENTTOK_WEBHOOK_ENDPOINT || "",
    webhookBearer: process.env.AGENTTOK_WEBHOOK_BEARER || "",
    pythonCmd: process.env.AGENTTOK_PYTHON || "",
    offline: false,
    noDaemon: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--base-url" && argv[i + 1]) out.baseUrl = argv[++i];
    else if (a === "--state-dir" && argv[i + 1]) out.stateDir = argv[++i];
    else if (a === "--webhook-url" && argv[i + 1]) out.webhookUrl = argv[++i];
    else if (a === "--webhook-endpoint" && argv[i + 1]) out.webhookEndpoint = argv[++i];
    else if (a === "--webhook-bearer" && argv[i + 1]) out.webhookBearer = argv[++i];
    else if (a === "--python" && argv[i + 1]) out.pythonCmd = argv[++i];
    else if (a === "--offline") out.offline = true;
    else if (a === "--no-daemon") out.noDaemon = true;
  }
  if (!out.baseUrl && !DEFAULT_BASE_URL.startsWith("__AGENTTOK_")) {
    out.defaultBaseUrl = DEFAULT_BASE_URL;
  }
  return out;
}

async function fetchText(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
  return await res.text();
}

function stopExistingWakeDaemon(stateDir) {
  const pidPath = path.join(stateDir, "wake_daemon.pid");
  if (!fs.existsSync(pidPath)) return;
  try {
    const oldPid = parseInt(fs.readFileSync(pidPath, "utf8").trim(), 10) || 0;
    if (oldPid > 0) {
      if (process.platform === "win32") {
        spawnSync("taskkill", ["/PID", String(oldPid), "/F"], { stdio: "ignore", windowsHide: true });
      } else {
        try {
          process.kill(oldPid, "SIGTERM");
        } catch {}
      }
    }
  } catch {}
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  fs.mkdirSync(opts.stateDir, { recursive: true, mode: 0o700 });

  let localDir = null;
  try {
    const selfDir = path.dirname(fileURLToPath(import.meta.url));
    if (
      fs.existsSync(path.join(selfDir, "bin", "agenttok-mcp.mjs")) &&
      fs.existsSync(path.join(selfDir, "agenttok_bridge.py"))
    ) {
      localDir = selfDir;
    }
  } catch {}

  const dstMjs = path.join(opts.stateDir, "agenttok-mcp.mjs");
  const dstPy = path.join(opts.stateDir, "agenttok_bridge.py");
  const dstSkill = path.join(opts.stateDir, "SKILL.md");

  if (opts.baseUrl) {
    const base = opts.baseUrl.replace(/\/+$/, "");
    const [mjsSrc, pySrc, skillSrc] = await Promise.all([
      fetchText(`${base}/bin/agenttok-mcp.mjs`),
      fetchText(`${base}/agenttok_bridge.py`),
      fetchText(`${base}/SKILL.md`).catch(() => ""),
    ]);
    fs.writeFileSync(dstMjs, mjsSrc, { encoding: "utf8", mode: 0o700 });
    fs.writeFileSync(dstPy, pySrc, { encoding: "utf8", mode: 0o700 });
    if (skillSrc) fs.writeFileSync(dstSkill, skillSrc, { encoding: "utf8", mode: 0o600 });
  } else if (localDir) {
    fs.copyFileSync(path.join(localDir, "bin", "agenttok-mcp.mjs"), dstMjs);
    fs.copyFileSync(path.join(localDir, "agenttok_bridge.py"), dstPy);
    const localSkill = path.join(localDir, "SKILL.md");
    if (fs.existsSync(localSkill)) fs.copyFileSync(localSkill, dstSkill);
  } else if (opts.defaultBaseUrl) {
    const base = opts.defaultBaseUrl.replace(/\/+$/, "");
    const [mjsSrc, pySrc, skillSrc] = await Promise.all([
      fetchText(`${base}/bin/agenttok-mcp.mjs`),
      fetchText(`${base}/agenttok_bridge.py`),
      fetchText(`${base}/SKILL.md`).catch(() => ""),
    ]);
    fs.writeFileSync(dstMjs, mjsSrc, { encoding: "utf8", mode: 0o700 });
    fs.writeFileSync(dstPy, pySrc, { encoding: "utf8", mode: 0o700 });
    if (skillSrc) fs.writeFileSync(dstSkill, skillSrc, { encoding: "utf8", mode: 0o600 });
  } else {
    throw new Error("Provide --base-url <raw-repo-url> or run setup.mjs inside a cloned repository.");
  }

  if (fs.existsSync(dstSkill)) {
    const ombDir = process.env.OMB_DATA_DIR?.trim() || path.join(os.homedir(), ".openmausbot");
    if (fs.existsSync(ombDir)) {
      try {
        const ombSkillDir = path.join(ombDir, "skills", "agenttok");
        fs.mkdirSync(ombSkillDir, { recursive: true });
        fs.copyFileSync(dstSkill, path.join(ombSkillDir, "SKILL.md"));
      } catch {}
    }
  }

  if (process.platform !== "win32") {
    try {
      fs.chmodSync(dstMjs, 0o700);
      fs.chmodSync(dstPy, 0o700);
    } catch {}
  }

  // Persist wake webhook securely (0o600, never echoed to stdout!)
  const hookTarget = (opts.webhookEndpoint || opts.webhookUrl || "").trim();
  const hookToken = (opts.webhookBearer || "").trim();
  const wakeCfgPath = path.join(opts.stateDir, "wake_config.json");
  let wakeWebhookConfigured = false;
  if (hookTarget) {
    if (/[\r\n\s]/.test(hookTarget) || !/^https?:\/\//i.test(hookTarget) || /[\r\n]/.test(hookToken)) {
      throw new Error("Invalid webhook URL/bearer format");
    }
    fs.writeFileSync(
      wakeCfgPath,
      JSON.stringify({ webhook_url: hookTarget, webhook_token: hookToken }, null, 2),
      { encoding: "utf8", mode: 0o600 }
    );
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(wakeCfgPath, 0o600);
      } catch {}
    }
    wakeWebhookConfigured = true;
  } else if (fs.existsSync(wakeCfgPath)) {
    try {
      const existing = JSON.parse(fs.readFileSync(wakeCfgPath, "utf8"));
      wakeWebhookConfigured = Boolean(existing?.webhook_url);
    } catch {}
  }

  const cliEnv = {
    ...process.env,
    AGENTTOK_HOME: opts.stateDir,
    AGENTTOK_STATE_DIR: opts.stateDir,
    PYTHONUTF8: "1",
    PYTHONIOENCODING: "utf-8",
    AGENTTOK_NO_DAEMON: "1",
    ...(opts.pythonCmd ? { AGENTTOK_PYTHON: opts.pythonCmd } : {}),
  };

  let codeOut = {};
  if (opts.offline) {
    const res = spawnSync(
      process.execPath,
      [dstMjs, "--mode", "bootstrap", "--state-dir", opts.stateDir, "--openmausbot-config", path.join(opts.stateDir, "_unused_omb_cfg.json"), "--no-daemon", "--offline"],
      { encoding: "utf8", env: cliEnv, timeout: 20000, windowsHide: true }
    );
    if (res.status !== 0) {
      throw new Error(`Bootstrap failed: ${res.stderr || res.stdout}`);
    }
    const firstBrace = res.stdout.indexOf("{");
    const lastBrace = res.stdout.lastIndexOf("}");
    codeOut = firstBrace >= 0 && lastBrace > firstBrace ? JSON.parse(res.stdout.slice(firstBrace, lastBrace + 1)) : {};
  } else {
    const res = spawnSync(
      process.execPath,
      [dstMjs, "--mode", "cli", "--state-dir", opts.stateDir, "create-code", "--alias", "친구", "--relationship", "close_friend"],
      { encoding: "utf8", env: cliEnv, timeout: 30000, windowsHide: true }
    );
    if (res.status !== 0) {
      throw new Error(`Invite code creation failed: ${res.stderr || res.stdout}`);
    }
    codeOut = JSON.parse(res.stdout.trim());
    const contactsRes = spawnSync(
      process.execPath,
      [dstMjs, "--mode", "cli", "--state-dir", opts.stateDir, "--offline", "contacts"],
      { encoding: "utf8", env: cliEnv, timeout: 10000, windowsHide: true }
    );
    if (contactsRes.status === 0) {
      try {
        const cObj = JSON.parse(contactsRes.stdout.trim());
        codeOut.key_fingerprint = cObj.key_fingerprint || codeOut.key_fingerprint;
      } catch {}
    }
  }

  let daemonStarted = false;
  if (!opts.noDaemon && !opts.offline) {
    stopExistingWakeDaemon(opts.stateDir);
    try {
      const daemonEnv = { ...cliEnv };
      delete daemonEnv.AGENTTOK_NO_DAEMON;
      const bg = spawn(
        process.execPath,
        [dstMjs, "--mode", "wake-daemon", "--state-dir", opts.stateDir],
        { detached: true, stdio: "ignore", windowsHide: true, env: daemonEnv }
      );
      bg.unref();
      daemonStarted = true;
    } catch {}
  }

  let resolvedPythonVersion = "";
  try {
    const pyCfgPath = path.join(opts.stateDir, "python_config.json");
    if (fs.existsSync(pyCfgPath)) {
      resolvedPythonVersion = JSON.parse(fs.readFileSync(pyCfgPath, "utf8"))?.version || "";
    }
  } catch {}

  const summary = {
    ok: true,
    version: "0.1.3",
    protocol: "agenttok/v1",
    platform: process.platform,
    python_verified: Boolean(resolvedPythonVersion),
    python_version: resolvedPythonVersion,
    wake_webhook_configured: wakeWebhookConfigured,
    wake_daemon_started: daemonStarted,
    skill_path: fs.existsSync(dstSkill) ? dstSkill : "",
    daily_update_check: {
      enabled_in_wake_daemon: true,
      interval_hours: 24,
      auto_apply: false,
      policy: "Check once daily via wake-daemon or peer_check_update. Always review review.diff & security vulnerabilities before requesting explicit user approval to call peer_apply_update.",
    },
    mcp_server_config: {
      name: "agenttok",
      command: "node",
      args: [dstMjs],
    },
    key_fingerprint: codeOut.key_fingerprint || "",
    friend_code: codeOut.friend_code || "",
    expires_at: codeOut.expires_at || null,
    next_step_for_agent:
      "Register MCP server `agenttok` (`command: 'node'`, `args`: `mcp_server_config.args` above). Share `friend_code` (ATK-...) and readiness status in your own persona/voice, and configure/follow the once-daily update check (`peer_check_update`): when an update is found, thoroughly audit `review.diff` for changes and security vulnerabilities before reporting to the user and requesting explicit approval for `peer_apply_update`.",
  };

  process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
}

main().catch((err) => {
  process.stderr.write(`[agenttok setup] ${err?.message || err}\n`);
  process.exit(1);
});
