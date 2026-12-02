// rea / jadx / apktool CLI wrappers for rea-autopilot.
// All commands run with rea's bundled node24 because rea requires Node >=22.23.4.
import { spawnSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, createWriteStream } from "node:fs";
import path from "node:path";

export const REA_DIR = "E:/Workspace/Work/rea";
export const NODE24 = path.join(
  REA_DIR,
  ".local-tools/node/node24.22.1/node-v24.22.1-win-x64/node.exe",
);
export const REA_MJS = path.join(REA_DIR, "scripts/rea.mjs");
export const JADX_BAT = path.join(REA_DIR, ".local-tools/android/jadx-1.5.3/bin/jadx.bat");
export const APKTOOL_BAT = path.join(REA_DIR, ".local-tools/android/apktool.bat");

export function sha256File(file) {
  const h = createHash("sha256");
  h.update(readFileSync(file));
  return h.digest("hex");
}

function checkPrereqs() {
  const missing = [NODE24, REA_MJS, JADX_BAT, APKTOOL_BAT].filter((p) => !existsSync(p));
  if (missing.length) throw new Error("Missing toolchain files:\n  " + missing.join("\n  "));
  if (!existsSync(REA_DIR + "/dist")) throw new Error("rea dist/ missing - run npm run build inside rea repo");
}

export function envSelfcheck() {
  checkPrereqs();
  // codex must be callable
  const probe = spawnSync("codex", ["--version"], { encoding: "utf8", shell: true, timeout: 30000 });
  if (probe.status !== 0) throw new Error("codex CLI not callable: " + (probe.stderr || "no output"));
  return { codexVersion: String(probe.stdout || "").trim() };
}

export const JADX_MCP_JAR = path.join(REA_DIR, ".local-tools/android/jadx-headless-mcp-0.7.1-all.jar");
export const JDK_BIN = path.join(REA_DIR, ".local-tools/jdk/temurin21/jdk-21.0.9+10/bin");

export function reaEnv() {
  return {
    ...process.env,
    REA_CAPTURE_DECODER_OLD_GENERATION_MIB: "1024",
    REA_JADX_MCP_JAR: JADX_MCP_JAR,
    JAVA_HOME: path.dirname(JDK_BIN),
    PATH: `${JDK_BIN};${process.env.PATH || process.env.Path || ""}`,
  };
}

/**
 * Run a rea CLI command, return parsed JSON (or raw string on parse failure).
 */
export function reaCmd(args, { timeoutMs = 900000 } = {}) {
  const res = spawnSync(NODE24, [REA_MJS, ...args], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 512 * 1024 * 1024,
    env: reaEnv(),
  });
  if (res.error) throw new Error(`rea ${args[0]} failed to start: ${res.error.message}`);
  if (res.status !== 0) {
    throw new Error(`rea ${args[0]} exit ${res.status}: ${(res.stderr || res.stdout || "").slice(0, 2000)}`);
  }
  return res.stdout;
}

/**
 * Long-running binary tool (jadx/apktool) with live exit tracking.
 */
export function runTool(cmd, args, { timeoutMs = 1800000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { shell: true, windowsHide: true, env: reaEnv() });
    let stdout = "", stderr = "", killed = false;
    const timer = setTimeout(() => {
      killed = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.stdout.on("data", (d) => { stdout += d; if (stdout.length > 4e6) stdout = stdout.slice(-2e6); });
    child.stderr.on("data", (d) => { stderr += d; if (stderr.length > 4e6) stderr = stderr.slice(-2e6); });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (killed) return reject(new Error(`${cmd} timed out after ${timeoutMs}ms`));
      resolve({ code, stdout: stdout.slice(-8000), stderr: stderr.slice(-8000) });
    });
    child.on("error", (e) => { clearTimeout(timer); reject(e); });
  });
}

/**
 * codex exec round: long prompt via stdin, non-interactive, no approvals.
 * sandbox: "bypass" (default, full access) | "read-only"
 * creds: { provider, model, providerConfig: {PROVIDER: {name, base_url, wire_api, experimental_bearer_token}} }
 *   injected via -c overrides; ~/.codex/config.toml is never edited on disk.
 */
function credsToArgs(creds = {}) {
  const args = [];
  if (creds.providerConfig) {
    for (const [prov, fields] of Object.entries(creds.providerConfig)) {
      for (const [k, v] of Object.entries(fields)) {
        const val = typeof v === "string" ? `"${v}"` : String(v);
        args.push("-c", `model_providers.${prov}.${k}=${val}`);
      }
    }
  }
  if (creds.provider) args.push("-c", `model_provider="${creds.provider}"`);
  if (creds.model) args.push("-m", creds.model);
  return args;
}

export function codexExecRound({ promptText, cwd, outputLastFile, streamLogFile, effort = "medium", timeoutMs = 30 * 60000, sandbox = "bypass", creds = {} }) {
  return new Promise((resolve) => {
    const sandboxFlag = sandbox === "read-only"
      ? "-s read-only"
      : "--dangerously-bypass-approvals-and-sandbox";
    const args = ["exec", sandboxFlag, "--skip-git-repo-check", ...credsToArgs(creds), "-c", "model_reasoning_effort=" + effort, "-o", `"${outputLastFile}"`, "-"];
    const argStr = args.join(" ");
    // shell:true on win32 resolves codex.cmd; prompt flows via stdin.
    // reaEnv() gives the agent's shells JAVA_HOME / REA_JADX_MCP_JAR so rea+jadx work out of the box.
    const child = spawn("codex " + argStr, {
      shell: true,
      cwd,
      windowsHide: true,
      env: reaEnv(),
    });
    let out = "", timedOut = false, done = false;
    let logStream = null;
    if (streamLogFile) {
      logStream = createWriteStream(streamLogFile, { flags: "a" });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      // Windows: child.kill() only kills the cmd.exe wrapper, leaving codex.exe
      // holding the stdio pipes (close event never fires). Kill the whole tree.
      if (process.platform === "win32" && child.pid) {
        spawn("taskkill", ["/T", "/F", "/PID", String(child.pid)], { shell: true, windowsHide: true });
      } else {
        child.kill("SIGKILL");
      }
      // last-resort: if pipes are somehow still held, force-resolve after 30s
      setTimeout(() => { if (!done) { done = true; logStream?.end(); resolve({ exitCode: -1, timedOut: true, output: out }); } }, 30000);
    }, timeoutMs);
    child.stdout.on("data", (d) => { out += d; if (out.length > 8e6) out = out.slice(-4e6); logStream?.write(d); });
    child.stderr.on("data", (d) => { out += d; logStream?.write(d); });
    child.on("close", (code) => {
      done = true; clearTimeout(timer); logStream?.end();
      resolve({ exitCode: code, timedOut, output: out });
    });
    child.on("error", (e) => {
      done = true; clearTimeout(timer); logStream?.end();
      resolve({ exitCode: -2, timedOut, output: out + "\n[spawn error] " + e.message });
    });
    child.stdin.write(promptText);
    child.stdin.end();
  });
}
