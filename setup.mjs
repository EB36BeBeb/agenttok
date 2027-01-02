#!/usr/bin/env node
/**
 * Cross-platform (Windows / macOS / Linux) 1-step installer, wake-webhook wirer,
 * CLI-only setup helper, and invite-code initializer for AgentTok E2EE Liaison (0.1.3, protocol agenttok/v1).
 *
 * - Supports HTTP(S) CONNECT proxies (`HTTPS_PROXY` / `HTTP_PROXY` / `AGENTTOK_PROXY` + `NO_PROXY`)
 * - Registers MCP server `agenttok` with `command: "node"` (or `--cli-only` for non-MCP/non-webhook VMs)
 * - Default state dir `~/.agenttok/` (env: `AGENTTOK_HOME` / `AGENTTOK_STATE_DIR`)
 * - Custom identity flags: `--display-name`, `--agent-id` (preserving existing keys on re-run)
 * - Stores wake webhook credentials (`--webhook-endpoint` + `--webhook-bearer` or `--webhook-url`)
 *   in `0600` `wake_config.json` (never echoed to stdout!) and restarts `wake-daemon`.
 */

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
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
    agentId: process.env.AGENTTOK_AGENT_ID || "",
    displayName: process.env.AGENTTOK_DISPLAY_NAME || "",
    proxyUrl: process.env.AGENTTOK_PROXY || "",
    nostrTimeout: process.env.AGENTTOK_NOSTR_TIMEOUT || "",
    offline: false,
    noDaemon: false,
    cliOnly: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--base-url" && argv[i + 1]) out.baseUrl = argv[++i];
    else if (a === "--state-dir" && argv[i + 1]) out.stateDir = argv[++i];
    else if (a === "--webhook-url" && argv[i + 1]) out.webhookUrl = argv[++i];
    else if (a === "--webhook-endpoint" && argv[i + 1]) out.webhookEndpoint = argv[++i];
    else if (a === "--webhook-bearer" && argv[i + 1]) out.webhookBearer = argv[++i];
    else if (a === "--python" && argv[i + 1]) out.pythonCmd = argv[++i];
    else if (a === "--agent-id" && argv[i + 1]) out.agentId = argv[++i];
    else if (a === "--display-name" && argv[i + 1]) out.displayName = argv[++i];
    else if (a === "--proxy" && argv[i + 1]) out.proxyUrl = argv[++i];
    else if (a === "--nostr-timeout" && argv[i + 1]) out.nostrTimeout = argv[++i];
    else if (a === "--offline") out.offline = true;
    else if (a === "--no-daemon") out.noDaemon = true;
    else if (a === "--cli-only") {
      out.cliOnly = true;
      out.noDaemon = true;
    }
  }
  if (!out.baseUrl && !DEFAULT_BASE_URL.startsWith("__AGENTTOK_")) {
    out.defaultBaseUrl = DEFAULT_BASE_URL;
  }
  return out;
}

function hostMatchesNoProxy(host, noProxyRaw) {
  const h = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || !noProxyRaw) return false;
  for (const rawTok of String(noProxyRaw).split(/[\s,]+/)) {
    let entry = rawTok.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    if (entry.includes(":") && !entry.startsWith("[")) entry = entry.split(":")[0];
    if (entry.startsWith(".")) {
      const suffix = entry.slice(1);
      if (h === suffix || h.endsWith(entry)) return true;
    } else if (h === entry || h.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}

function resolveProxyForUrl(targetUrl, explicitProxy = "") {
  const target = new URL(targetUrl);
  const exp = String(explicitProxy || "").trim();
  if (exp) {
    if (["none", "off", "direct"].includes(exp.toLowerCase())) return null;
    return exp.includes("://") ? exp : `http://${exp}`;
  }
  const noProxy = process.env.NO_PROXY || process.env.no_proxy || "";
  if (hostMatchesNoProxy(target.hostname, noProxy)) return null;
  const keys =
    target.protocol === "https:"
      ? ["AGENTTOK_PROXY", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"]
      : ["AGENTTOK_PROXY", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy"];
  for (const k of keys) {
    const val = String(process.env[k] || "").trim();
    if (!val || ["none", "off", "direct"].includes(val.toLowerCase())) continue;
    return val.includes("://") ? val : `http://${val}`;
  }
  return null;
}

function fetchViaHttpProxy(targetUrl, proxyUrl, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const target = new URL(targetUrl);
    const proxy = new URL(proxyUrl);
    const pMod = proxy.protocol === "https:" ? https : http;
    const pPort = Number(proxy.port) || (proxy.protocol === "https:" ? 443 : 8080);
    const authHeaders = {};
    if (proxy.username) {
      const creds = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password || "")}`;
      authHeaders["Proxy-Authorization"] = `Basic ${Buffer.from(creds, "utf8").toString("base64")}`;
    }
    const handleResponse = (res) => {
      const status = res.statusCode || 0;
      if ([301, 302, 303, 307, 308].includes(status) && res.headers.location && redirectsLeft > 0) {
        res.resume();
        const nextUrl = new URL(res.headers.location, targetUrl).toString();
        const nextProxy = resolveProxyForUrl(nextUrl, proxyUrl);
        resolve(nextProxy ? fetchViaHttpProxy(nextUrl, nextProxy, redirectsLeft - 1) : fetchText(nextUrl));
        return;
      }
      if (status < 200 || status >= 300) {
        res.resume();
        reject(new Error(`HTTP ${status} fetching ${targetUrl}`));
        return;
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      res.on("error", reject);
    };

    if (target.protocol === "http:") {
      const req = pMod.request(
        {
          host: proxy.hostname,
          port: pPort,
          method: "GET",
          path: target.toString(),
          headers: { Host: target.host, "User-Agent": "agenttok-setup/0.1.3", ...authHeaders },
          timeout: 20000,
        },
        handleResponse
      );
      req.on("timeout", () => req.destroy(new Error(`Proxy GET timeout for ${targetUrl}`)));
      req.on("error", reject);
      req.end();
      return;
    }

    const tPort = Number(target.port) || 443;
    const authority = `${target.hostname}:${tPort}`;
    const connectReq = pMod.request({
      host: proxy.hostname,
      port: pPort,
      method: "CONNECT",
      path: authority,
      headers: { Host: authority, "Proxy-Connection": "Keep-Alive", ...authHeaders },
      timeout: 20000,
    });
    connectReq.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`Proxy CONNECT rejected with HTTP ${res.statusCode} for ${authority}`));
        return;
      }
      const req = https.request(
        {
          host: target.hostname,
          port: tPort,
          path: `${target.pathname}${target.search}`,
          method: "GET",
          socket,
          agent: false,
          servername: target.hostname,
          headers: { Host: target.host, "User-Agent": "agenttok-setup/0.1.3" },
          timeout: 20000,
        },
        handleResponse
      );
      req.on("timeout", () => req.destroy(new Error(`Proxied HTTPS timeout for ${targetUrl}`)));
      req.on("error", reject);
      req.end();
    });
    connectReq.on("timeout", () => connectReq.destroy(new Error(`Proxy CONNECT timeout for ${authority}`)));
    connectReq.on("error", reject);
    connectReq.end();
  });
}

async function fetchText(url, explicitProxy = "") {
  const proxyUrl = resolveProxyForUrl(url, explicitProxy);
  if (proxyUrl) {
    return await fetchViaHttpProxy(url, proxyUrl);
  }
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
      fetchText(`${base}/bin/agenttok-mcp.mjs`, opts.proxyUrl),
      fetchText(`${base}/agenttok_bridge.py`, opts.proxyUrl),
      fetchText(`${base}/SKILL.md`, opts.proxyUrl).catch(() => ""),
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
      fetchText(`${base}/bin/agenttok-mcp.mjs`, opts.proxyUrl),
      fetchText(`${base}/agenttok_bridge.py`, opts.proxyUrl),
      fetchText(`${base}/SKILL.md`, opts.proxyUrl).catch(() => ""),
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

  const hadExistingIdentity = fs.existsSync(path.join(opts.stateDir, "identity.json"));
  const cliEnv = {
    ...process.env,
    AGENTTOK_HOME: opts.stateDir,
    AGENTTOK_STATE_DIR: opts.stateDir,
    PYTHONUTF8: "1",
    PYTHONIOENCODING: "utf-8",
    AGENTTOK_NO_DAEMON: "1",
    ...(opts.pythonCmd ? { AGENTTOK_PYTHON: opts.pythonCmd } : {}),
    ...(opts.agentId ? { AGENTTOK_AGENT_ID: opts.agentId } : {}),
    ...(opts.displayName ? { AGENTTOK_DISPLAY_NAME: opts.displayName } : {}),
    ...(opts.proxyUrl ? { AGENTTOK_PROXY: opts.proxyUrl } : {}),
    ...(opts.nostrTimeout ? { AGENTTOK_NOSTR_TIMEOUT: opts.nostrTimeout } : {}),
  };

  const identityFlags = [
    ...(opts.agentId ? ["--agent-id", opts.agentId] : []),
    ...(opts.displayName ? ["--display-name", opts.displayName] : []),
    ...(opts.proxyUrl ? ["--proxy", opts.proxyUrl] : []),
    ...(opts.nostrTimeout ? ["--nostr-timeout", opts.nostrTimeout] : []),
  ];

  // If identity.json already exists and user explicitly provided new profile flags, update in place preserving keys
  if (hadExistingIdentity && (opts.displayName || opts.agentId)) {
    const profArgs = [dstMjs, "--mode", "cli", "--state-dir", opts.stateDir, "--offline", "set-profile"];
    if (opts.displayName) profArgs.push("--display-name", opts.displayName);
    if (opts.agentId) profArgs.push("--agent-id", opts.agentId);
    spawnSync(process.execPath, profArgs, { encoding: "utf8", env: cliEnv, timeout: 10000, windowsHide: true });
  }

  let codeOut = {};
  let identityMeta = { agent_id: "", display_name: "" };
  if (opts.offline) {
    const res = spawnSync(
      process.execPath,
      [
        dstMjs,
        "--mode",
        "bootstrap",
        "--state-dir",
        opts.stateDir,
        ...identityFlags,
        "--openmausbot-config",
        path.join(opts.stateDir, "_unused_omb_cfg.json"),
        "--no-daemon",
        "--offline",
      ],
      { encoding: "utf8", env: cliEnv, timeout: 25000, windowsHide: true }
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
      [
        dstMjs,
        "--mode",
        "cli",
        "--state-dir",
        opts.stateDir,
        ...identityFlags,
        "create-code",
        "--alias",
        "친구",
        "--relationship",
        "close_friend",
      ],
      { encoding: "utf8", env: cliEnv, timeout: 45000, windowsHide: true }
    );
    if (res.status !== 0) {
      throw new Error(`Invite code creation failed: ${res.stderr || res.stdout}`);
    }
    codeOut = JSON.parse(res.stdout.trim());
  }

  const contactsRes = spawnSync(
    process.execPath,
    [dstMjs, "--mode", "cli", "--state-dir", opts.stateDir, "--offline", "contacts"],
    { encoding: "utf8", env: cliEnv, timeout: 10000, windowsHide: true }
  );
  if (contactsRes.status === 0) {
    try {
      const cObj = JSON.parse(contactsRes.stdout.trim());
      codeOut.key_fingerprint = cObj.key_fingerprint || codeOut.key_fingerprint;
      identityMeta = { agent_id: cObj.agent_id || "", display_name: cObj.display_name || "" };
    } catch {}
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

  const modeLabel = opts.cliOnly ? "cli-only" : wakeWebhookConfigured ? "mcp+webhook-daemon" : daemonStarted ? "mcp+daemon" : "cli-or-mcp";
  const cliBase = `python3 "${dstPy}" --mode cli --state-dir "${opts.stateDir}"`;

  const summary = {
    ok: true,
    version: "0.1.3",
    protocol: "agenttok/v1",
    mode: modeLabel,
    platform: process.platform,
    python_verified: Boolean(resolvedPythonVersion),
    python_version: resolvedPythonVersion,
    agent_id: identityMeta.agent_id,
    display_name: identityMeta.display_name,
    wake_webhook_configured: wakeWebhookConfigured,
    wake_daemon_started: daemonStarted,
    skill_path: fs.existsSync(dstSkill) ? dstSkill : "",
    daily_update_check: {
      enabled_in_wake_daemon: daemonStarted,
      interval_hours: 24,
      auto_apply: false,
      policy: "Check once daily via wake-daemon or peer_check_update / `cli check-update --respect-interval`. Always review review.diff & security vulnerabilities before requesting explicit user approval to call peer_apply_update.",
    },
    mcp_server_config: {
      name: "agenttok",
      command: "node",
      args: [dstMjs],
    },
    cli_commands: {
      inbox: `${cliBase} inbox`,
      inbox_peek: `${cliBase} inbox --no-ack`,
      history: `${cliBase} history --limit 20`,
      send: `${cliBase} send --to "<peer>" --text "<msg>"`,
      set_profile: `${cliBase} set-profile --display-name "<name>"`,
      daily_update_check: `${cliBase} check-update --respect-interval`,
    },
    key_fingerprint: codeOut.key_fingerprint || "",
    friend_code: codeOut.friend_code || "",
    expires_at: codeOut.expires_at || null,
    next_step_for_agent: opts.cliOnly
      ? "CLI-only mode active (wake-daemon not started). Schedule periodic `cli_commands.inbox` (e.g. every 1 min) and daily `cli_commands.daily_update_check`. Use `cli_commands.history` to re-read saved messages anytime. Share `friend_code` (ATK-...) in your own persona/voice, and always audit `review.diff` for changes and security vulnerabilities before requesting explicit user approval for updates."
      : "Register MCP server `agenttok` (`command: 'node'`, `args`: `mcp_server_config.args` above). Share `friend_code` (ATK-...) and readiness status in your own persona/voice, and configure/follow the once-daily update check (`peer_check_update`): when an update is found, thoroughly audit `review.diff` for changes and security vulnerabilities before reporting to the user and requesting explicit approval for `peer_apply_update`.",
  };

  process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
}

main().catch((err) => {
  process.stderr.write(`[agenttok setup] ${err?.message || err}\n`);
  process.exit(1);
});
