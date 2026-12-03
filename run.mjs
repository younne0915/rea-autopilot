#!/usr/bin/env node
// rea-autopilot: autonomous APK reverse-engineering pipeline.
// Usage:
//   node run.mjs <apk-path> "<reversing goal>" [options]
// Options:
//   --max-rounds <n>     analysis round cap (default 8)
//   --round-min <m>      per-round timeout in minutes (default 30)
//   --effort <level>     codex reasoning effort for analysis rounds (default medium)
//   --resume <run_id>    resume an existing run (skips prep if done)

import { mkdirSync, writeFileSync, readFileSync, existsSync, cpSync, copyFileSync, rmSync, readdirSync, statSync, linkSync, symlinkSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import {
  REA_DIR, NODE24, REA_MJS, JADX_BAT, APKTOOL_BAT,
  sha256File, envSelfcheck, reaCmd, runTool, codexExecRound,
} from "./lib/rea.mjs";
import { buildSlimApk, checkSigningBlockMagic } from "./lib/slim-apk.mjs";
import { loadState, saveState, stateFingerprint, isValidState, normalizeState } from "./lib/state.mjs";
import { extractJsonBlock } from "./lib/jsonl.mjs";
import { recoverFromLog } from "./lib/recover.mjs";

const ROOT = "E:/Workspace/Work/rea-autopilot";
const PROMPTS = `${ROOT}/prompts`;

// ---------- CLI ----------
const argv = process.argv.slice(2);
function argVal(flag) {
  const i = argv.indexOf(flag);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : null;
}
// --prep-from <run_id>: reuse an earlier run's prep artifacts (apktool/jadx/target.apk/unpacked dex)
// instead of re-decompiling the same APK. Positional args must come first.
const VALUE_FLAGS = new Set(["--max-rounds", "--round-min", "--effort", "--resume", "--prep-from", "--provider", "--model", "--api-key", "--seed"]);
const POSITIONALS = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith("--")) { if (VALUE_FLAGS.has(a)) i++; continue; }
  POSITIONALS.push(a);
}
let APK_IN = POSITIONALS[0];
const GOAL = POSITIONALS[1];
const PREP_FROM = argVal("--prep-from");
const SEED_NOTE = argVal("--seed");
if (!APK_IN || !GOAL) {
  console.error(`Usage: node run.mjs <apk-path> "<reversing goal>" [--max-rounds 8] [--round-min 30] [--effort medium]`);
  process.exit(2);
}
const APK_IN_ABS = path.resolve(APK_IN.replace(/"/g, ""));
if (!existsSync(APK_IN_ABS)) { console.error(`[fatal] APK not found: ${APK_IN_ABS}`); process.exit(2); }
const MAX_ROUNDS = Number(argVal("--max-rounds") || 8);
const ROUND_MIN = Number(argVal("--round-min") || 30);
const EFFORT = argVal("--effort") || "medium";
const RESUME_ID = argVal("--resume");

// credentials: CLI args win, then config.json, then codex config.toml default
// config.json shape: { "provider": "DEEPSEEK", "model": "deepseek-chat",
//                      "providerConfig": { "DEEPSEEK": { "name": "deepseek", "base_url": "...", "wire_api": "responses", "experimental_bearer_token": "sk-..." } } }
const CFG_FILE = `${ROOT}/config.json`;
function loadCfg() {
  try { return JSON.parse(readFileSync(CFG_FILE, "utf8")); } catch { return {}; }
}
const cfg = loadCfg();
const CREDS = {
  provider: argVal("--provider") || cfg.provider || "",
  model: argVal("--model") || cfg.model || "",
  providerConfig: cfg.providerConfig || {},
};
if (argVal("--provider") || argVal("--model")) {
  writeFileSync(CFG_FILE, JSON.stringify(CREDS, null, 2), "utf8");
  log("credentials saved to config.json");
}
function credsOrDie() {
  if (!CREDS.provider || !CREDS.model) {
    console.error("[fatal] no LLM provider configured. Create config.json with provider/model/providerConfig (see run.mjs header) or pass --provider <NAME> --model <model>.");
    process.exit(2);
  }
}

// ---------- run dir ----------
function stamp() {
  const d = new Date(), p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
}
let RUN_ID = RESUME_ID;
let RUN_DIR;
if (RUN_ID) {
  RUN_DIR = `${ROOT}/runs/${RUN_ID}`;
  if (!existsSync(RUN_DIR)) { console.error(`[fatal] run not found: ${RUN_DIR}`); process.exit(2); }
} else {
  RUN_ID = `${stamp()}-${path.basename(APK_IN_ABS, ".apk").replace(/[^\w-]/g, "_").slice(0, 40)}`;
  RUN_DIR = `${ROOT}/runs/${RUN_ID}`;
  mkdirSync(RUN_DIR, { recursive: true });
}
const WS = `${RUN_DIR}/workspace`;
const LOGS = `${RUN_DIR}/logs`;
const EVID = `${WS}/evidence`;
for (const d of [WS, LOGS, EVID]) mkdirSync(d, { recursive: true });

function log(msg) {
  const line = `[${new Date().toISOString()}] ${msg}`;
  console.log(line);
  writeFileSync(`${LOGS}/orchestrator.log`, line + "\n", { flag: "a" });
}

// ---------- prompt rendering ----------
function render(tplFile, vars) {
  let t = readFileSync(tplFile, "utf8");
  for (const [k, v] of Object.entries(vars)) t = t.replaceAll(`{{${k}}}`, v);
  return t;
}

// extractJsonBlock now imported from ./lib/jsonl.mjs

// ---------- Phase 1: deterministic prep ----------
function countFiles(dir, ext) {
  let n = 0;
  const walk = (d) => {
    let entries; try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory()) walk(`${d}/${e.name}`);
      else if (e.name.endsWith(ext)) n++;
    }
  };
  walk(dir);
  return n;
}

function linkDirInto(src, dst) {
  if (!existsSync(src)) return false;
  if (existsSync(dst)) return true;
  if (process.platform === "win32") {
    const r = spawnSync("cmd", ["/c", "mklink", "/J", dst.replace(/\//g, "\\"), src.replace(/\//g, "\\")], { encoding: "utf8", windowsHide: true });
    if (r.status === 0) return true;
    log(`[warn] junction failed for ${dst} - copying instead: ${String(r.stderr || r.stdout || "").slice(0, 200)}`);
  } else {
    try { symlinkSync(src, dst, "dir"); return true; } catch {}
  }
  cpSync(src, dst, { recursive: true });
  return true;
}

// Seed a run from an earlier run's workspace: no re-copy of a multi-GB APK, no apktool/jadx re-run.
async function prepFrom(fromId) {
  log(`=== Phase 1 (seeded): reusing prep artifacts from run ${fromId} ===`);
  const SRC = `${ROOT}/runs/${fromId}/workspace`;
  if (!existsSync(SRC)) throw new Error(`--prep-from workspace not found: ${SRC}`);

  const APK = `${WS}/target.apk`;
  if (!existsSync(APK)) {
    try { linkSync(`${SRC}/target.apk`, APK); log("target.apk hardlinked (read-only copy reused)"); }
    catch { cpSync(`${SRC}/target.apk`, APK); log("target.apk copied"); }
  }
  const sha = sha256File(APK);

  for (const d of ["apktool", "jadx_src", "jadx_unpacked", "jadx_realms"]) {
    if (existsSync(`${SRC}/${d}`)) { linkDirInto(`${SRC}/${d}`, `${WS}/${d}`); log(`linked ${d}`); }
  }

  // small evidence / unpacked artifacts: copy (do not link files)
  const SRC_EVID = `${SRC}/evidence`;
  if (existsSync(SRC_EVID)) {
    for (const e of readdirSync(SRC_EVID)) {
      const p = `${SRC_EVID}/${e}`;
      try { if (statSync(p).size < 16e6 && !existsSync(`${EVID}/${e}`)) copyFileSync(p, `${EVID}/${e}`); } catch {}
    }
  }
  for (const f of ["unpacked_classes1.dex", "unpacked_classes2.dex", "unpack_full.py", "REPRO.md"]) {
    if (existsSync(`${SRC}/${f}`) && !existsSync(`${WS}/${f}`)) { try { copyFileSync(`${SRC}/${f}`, `${WS}/${f}`); } catch {} }
  }

  let pkgName = "unknown";
  try {
    const pkg = JSON.parse(readFileSync(`${EVID}/package.json`, "utf8"));
    pkgName = pkg?.normalized_result?.manifest?.package || pkg?.normalized_result?.package_name || pkgName;
  } catch {}

  const javaShell = existsSync(`${WS}/jadx_src`) ? countFiles(`${WS}/jadx_src`, ".java") : 0;
  const javaReal = existsSync(`${WS}/jadx_unpacked`) ? countFiles(`${WS}/jadx_unpacked`, ".java") : 0;

  const briefing = `# Run briefing (seeded from run ${fromId})
- APK: ${APK} (read-only copy)
- SHA-256: ${sha}
- Package: ${pkgName}
- Shell-layer jadx sources (only the packer stub, ~${javaShell} files): ${WS}/jadx_src
- REAL app jadx sources (unpacked from the packer, ${javaReal} java files) - USE THIS ONE: ${WS}/jadx_unpacked/sources
- Unpacked dex: ${WS}/unpacked_classes1.dex, ${WS}/unpacked_classes2.dex
- apktool output: ${WS}/apktool (manifest, resources.arsc, smali is STUB-only, assets/, lib/)
- Evidence JSON: ${EVID}/signature.json, ${EVID}/package.json
- Reversing goal: ${GOAL}
`;
  writeFileSync(`${WS}/briefing.md`, briefing, "utf8");
  log(`prep(seeded) done: shell java=${javaShell}, real java=${javaReal}`);
  return { APK, sha, pkgName, javaCount: javaReal };
}

async function prep() {
  log("=== Phase 1: deterministic prep ===");
  if (PREP_FROM) return prepFrom(PREP_FROM);
  const t0 = Date.now();
  // read-only copy of the apk into the workspace
  const APK = `${WS}/target.apk`;
  cpSync(APK_IN_ABS, APK);
  const sha = sha256File(APK);
  log(`apk copied, sha256=${sha}`);

  // rea evidence: signature + package declarations (structured JSON, zero LLM).
  // rea's whole-file admission limit is 512 MiB; bigger APKs get a slim copy
  // (manifest + META-INF + arsc + dex only) for these two calls. apktool/jadx
  // below still run on the FULL copy.
  const REA_ADMISSION_LIMIT = 512 * 1024 * 1024;
  let SIG_APK = APK;
  if (statSync(APK).size > REA_ADMISSION_LIMIT) {
    const slim = `${WS}/target-slim.apk`;
    const slimInfo = buildSlimApk(APK, slim);
    SIG_APK = slim;
    writeFileSync(`${EVID}/slim-copy.json`, JSON.stringify({
      reason: `rea whole-file admission limit is ${REA_ADMISSION_LIMIT} bytes`,
      source_apk: APK, slim_apk: slim, slim_size: slimInfo.size,
      kept_entries: slimInfo.kept, note: "v2/v3 signing block is NOT carried into the slim copy",
    }, null, 2), "utf8");
    const v2 = checkSigningBlockMagic(APK);
    writeFileSync(`${EVID}/v2block-check.json`, JSON.stringify(v2, null, 2), "utf8");
    log(`apk exceeds rea admission limit - slim copy built: ${slimInfo.size}B, ${slimInfo.keptEntries}/${slimInfo.cdCount} entries kept; v2 block present in full apk: ${v2.apk_signing_block}`);
  }

  try {
    const sigJson = reaCmd(["inspect-apk-signature", SIG_APK, "--format", "json", "--detail", "summary", "--evidence_output", `${EVID}/signature.evidence.json`]);
    writeFileSync(`${EVID}/signature.json`, sigJson, "utf8");
    log("signature evidence written");
  } catch (e) {
    log(`[warn] signature evidence failed (continuing): ${String(e.message).slice(0, 300)}`);
  }

  let pkgJson = null;
  try {
    pkgJson = reaCmd(["inspect-android-package", SIG_APK, "--format", "json", "--detail", "summary", "--evidence_output", `${EVID}/package.evidence.json`]);
    writeFileSync(`${EVID}/package.json`, pkgJson, "utf8");
    log("package evidence written");
  } catch (e) {
    log(`[warn] package evidence failed (continuing): ${String(e.message).slice(0, 300)}`);
  }

  // apktool: manifest/resources/smali on disk
  log("apktool decoding (this can take a while)...");
  const apkRes = await runTool(`"${APKTOOL_BAT}"`, ["d", "-f", "-o", `${WS}/apktool`, APK], { timeoutMs: 20 * 60000 });
  if (apkRes.code !== 0) log(`apktool exited ${apkRes.code} (continuing; manifest usually still decoded):\n${apkRes.stderr.slice(-800)}`);
  else log("apktool done");

  // jadx: full decompile to java sources
  log("jadx decompiling (this can take a while)...");
  const jadxRes = await runTool(`"${JADX_BAT}"`, ["--show-bad-code", "--deobf-min", "3", "-d", `${WS}/jadx_src`, APK], { timeoutMs: 30 * 60000 });
  log(`jadx exited ${jadxRes.code}${jadxRes.code !== 0 ? " (continuing with partial sources)" : ""}`);

  // count java sources for the briefing
  function countJava(dir) {
    let n = 0;
    const walk = (d) => {
      let entries; try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        if (e.isDirectory()) walk(`${d}/${e.name}`);
        else if (e.name.endsWith(".java")) n++;
      }
    };
    walk(dir);
    return n;
  }
  const javaCount = existsSync(`${WS}/jadx_src`) ? countJava(`${WS}/jadx_src`) : 0;

  // parse package name from evidence (best effort)
  let pkgName = "unknown";
  try {
    const pkg = JSON.parse(pkgJson);
    pkgName = pkg?.normalized_result?.manifest?.package || pkg?.normalized_result?.package_name
      || pkg?.normalized_result?.manifest?.attributes?.package || pkgName;
  } catch {}
  try { if (pkgName === "unknown" && existsSync(`${WS}/apktool/apktool.yml`)) {
    const y = readFileSync(`${WS}/apktool/apktool.yml`, "utf8");
    const m = y.match(/renameManifestPackage:\s*(\S+)/); if (m) pkgName = m[1];
  } } catch {}

  // briefing
  const briefing = `# Run briefing
- APK: ${APK} (read-only copy)
- SHA-256: ${sha}
- Package: ${pkgName}
- jadx java sources: ${javaCount} files under ${WS}/jadx_src
- apktool output: ${WS}/apktool (manifest: apktool/AndroidManifest.xml, resources.arsc, smali, assets)
- Evidence JSON: ${EVID}/signature.json, ${EVID}/package.json
- Reversing goal: ${GOAL}
`;
  const slimNote = existsSync(`${EVID}/slim-copy.json`)
    ? `\n- NOTE (big APK): rea's whole-file admission limit is 512 MiB; signature/package evidence was produced from the slim copy ${WS}/target-slim.apk (kept: AndroidManifest.xml, META-INF/**, resources.arsc, *.dex - see ${EVID}/slim-copy.json). The v2/v3 signing block is NOT carried into the slim copy, so signature.json reports v1-only. Check ${EVID}/v2block-check.json for whether the FULL apk carries an APK Signing Block (v2). The FULL apk remains at ${APK} for all other analysis (assets, lib/*.so, resources).\n`
    : "";
  writeFileSync(`${WS}/briefing.md`, briefing + slimNote, "utf8");
  log(`prep done in ${Math.round((Date.now() - t0) / 1000)}s`);
  return { APK, sha, pkgName, javaCount };
}

// ---------- Phase 2a: plan round (freeze checklist) ----------
async function planRound(ctx) {
  log("=== Plan round: freeze checklist ===");
  const prompt = render(`${PROMPTS}/plan.md`, {
    GOAL,
    APK_PATH: ctx.APK,
    APK_SHA256: ctx.sha,
    PACKAGE_NAME: ctx.pkgName,
    JADX_SRC_DIR: `${WS}/jadx_src`,
    EVIDENCE_DIR: EVID,
  });
  const out = `${LOGS}/plan.last.md`;
  const r = await codexExecRound({
    promptText: prompt, cwd: RUN_DIR, outputLastFile: out, effort: "low", timeoutMs: 10 * 60000,
    sandbox: "read-only", creds: CREDS,
  });
  const last = existsSync(out) ? readFileSync(out, "utf8") : "";
  const parsed = extractJsonBlock(last) || extractJsonBlock(r.output || "");
  if (!parsed || !Array.isArray(parsed.checklist) || parsed.checklist.length === 0) {
    log("[warn] planner produced no checklist - falling back to single-item checklist from goal text");
    return { checklist: [{ id: "C1", desc: GOAL, required_evidence: "concrete classes/methods/conditions with file citations", status: "pending", evidence: "" }], first_round_focus: GOAL };
  }
  return {
    checklist: parsed.checklist.map((c, i) => ({
      id: c.id || `C${i + 1}`,
      desc: String(c.desc || "").slice(0, 500),
      required_evidence: String(c.required_evidence || "").slice(0, 500),
      status: "pending", evidence: "",
    })),
    first_round_focus: String(parsed.first_round_focus || GOAL),
  };
}

// ---------- Phase 2b: judge round ----------
async function judgeRound(state, fps) {
  const prompt = render(`${PROMPTS}/judge.md`, {
    CHECKLIST_JSON: JSON.stringify(state.checklist, null, 1),
    FINDINGS_JSON: JSON.stringify(state.findings.slice(-40), null, 1),
    GAPS_JSON: JSON.stringify(state.gaps.slice(-20), null, 1),
    FP_PREV: fps.prev || "(none)", FP_LAST: fps.last || "(none)",
  });
  const out = `${LOGS}/judge-r${state.round}.last.md`;
  const r = await codexExecRound({
    promptText: prompt, cwd: RUN_DIR, outputLastFile: out, effort: "low", timeoutMs: 8 * 60000,
    sandbox: "read-only", creds: CREDS,
  });
  const last = existsSync(out) ? readFileSync(out, "utf8") : "";
  const parsed = extractJsonBlock(last) || extractJsonBlock(r.output || "");
  if (!parsed || !Array.isArray(parsed.items)) {
    log("[warn] judge output unparsable - using agent's own next_round_focus");
    return { all_met: false, progress_made: true, next_round_focus: state.next_round_focus || "continue toward the goal", strategy_hint: "" };
  }
  // apply judge's met/unmet verdict onto checklist (audit result is authoritative for status)
  for (const it of parsed.items) {
    const c = state.checklist.find((x) => x.id === it.id);
    if (c && it.status === "met") { c.status = "met"; if (!c.evidence) c.evidence = it.reason || ""; }
    if (c && it.status === "unmet" && c.status === "met") { /* keep met once met unless judge disputes with reason */ }
  }
  return {
    all_met: !!parsed.all_met,
    progress_made: parsed.progress_made !== false,
    next_round_focus: String(parsed.next_round_focus || "").slice(0, 800),
    strategy_hint: String(parsed.strategy_hint || "").slice(0, 800),
  };
}

// ---------- analysis round ----------
function seedContext() {
  const parts = [];
  if (PREP_FROM) {
    parts.push(
      `- WARNING: \`${WS}/jadx_src\` contains ONLY the packer stub dex (a few dozen files). ` +
      `The REAL application classes were unpacked from the NetEase NESec packer and are at \`${WS}/jadx_unpacked/sources\` (search that tree first).` +
      `\n- Run ${PREP_FROM} reverse-engineered the PACKER itself; its report is at \`${ROOT}/runs/${PREP_FROM}/findings.md\`. ` +
      `Read it only for packer context (string cipher, .so layout). Do not redo packer analysis.`
    );
  }
  if (SEED_NOTE && existsSync(SEED_NOTE)) parts.push(readFileSync(SEED_NOTE, "utf8").slice(0, 6000));
  return parts.length ? `\n## Seeded context (from earlier work - verify each lead, do not trust blindly)\n${parts.join("\n\n")}\n` : "";
}

async function analysisRound(state, focus, strategyNote) {
  const rnd = String(state.round).padStart(2, "0");
  const prompt = render(`${PROMPTS}/system.md`, {
    WORKSPACE: WS,
    APK_PATH: `${WS}/target.apk`,
    APK_SHA256: state.apk_sha256,
    PACKAGE_NAME: state.package_name,
    JADX_SRC_DIR: `${WS}/jadx_src`,
    APKTOOL_DIR: `${WS}/apktool`,
    EVIDENCE_DIR: EVID,
    GOAL: state.goal,
    ROUND: state.round,
    MAX_ROUNDS,
    FOCUS: focus,
    STRATEGY_NOTE: strategyNote || "(none)",
    SEED_CONTEXT: seedContext(),
  });
  writeFileSync(`${LOGS}/round-${rnd}.prompt.txt`, prompt, "utf8");
  log(`round ${state.round} launching codex exec (timeout ${ROUND_MIN} min), focus: ${focus.slice(0, 120)}`);
  const t0 = Date.now();
  const r = await codexExecRound({
    promptText: prompt,
    cwd: WS,
    outputLastFile: `${LOGS}/round-${rnd}.last.md`,
    streamLogFile: `${LOGS}/round-${rnd}.stream.log`,
    effort: EFFORT,
    timeoutMs: ROUND_MIN * 60000,
    creds: CREDS,
  });
  heartbeatLock(RUN_DIR);
  const dur = Math.round((Date.now() - t0) / 1000);
  log(`round ${state.round} finished in ${dur}s, exit=${r.exitCode}, timedOut=${r.timedOut}`);
  return { dur, exitCode: r.exitCode, timedOut: r.timedOut };
}

// ---------- post-round recovery: salvage findings when the agent skipped checkpointing ----------
async function recoverAndMerge(state, focus, streamLogFile) {
  try {
    const rec = await recoverFromLog({
      streamLogFile, focus,
      knownFindings: state.findings,
      creds: CREDS, cwd: RUN_DIR, logsDir: LOGS, roundNo: state.round,
    });
    if (!rec) return { recovered: 0 };
    let added = 0;
    let nextId = state.findings.length + 1;
    const knownClaims = new Set(state.findings.map((f) => f.claim.slice(0, 60)));
    for (const f of rec.findings || []) {
      const claim = String(f.claim || "").slice(0, 2000);
      if (!claim || knownClaims.has(claim.slice(0, 60))) continue;
      state.findings.push({
        id: `F${nextId++}`, round: state.round, claim,
        evidence: String(f.evidence || "").slice(0, 3000), files: [],
        confidence: ["high", "medium", "low"].includes(f.confidence) ? f.confidence : "medium",
      });
      knownClaims.add(claim.slice(0, 60));
      added++;
    }
    for (const g of rec.gaps || []) {
      const gs = String(g).slice(0, 500);
      if (gs && !state.gaps.includes(gs)) state.gaps.push(gs);
    }
    for (const cu of rec.checklist_updates || []) {
      const c = state.checklist.find((x) => x.id === cu.id);
      if (c && cu.status === "met") {
        c.status = "met";
        if (cu.evidence && !c.evidence) c.evidence = String(cu.evidence).slice(0, 2000);
      }
    }
    return { recovered: added };
  } catch (e) {
    log(`[warn] recovery pass failed: ${e.message.slice(0, 200)}`);
    return { recovered: 0 };
  }
}

// ---------- final report ----------
function renderReport(state) {
  const lines = [`# Reverse-engineering findings`, ``,
    `- APK: \`${state.apk}\` (sha256 ${state.apk_sha256})`,
    `- Goal: ${state.goal}`,
    `- Rounds: ${state.round} | Findings: ${state.findings.length}`, ``];
  lines.push(`## Checklist`);
  for (const c of state.checklist) {
    lines.push(`### ${c.id} [${c.status}] ${c.desc}`);
    if (c.evidence) lines.push(`- evidence: ${c.evidence}`);
    lines.push(`- required: ${c.required_evidence || "-"}\n`);
  }
  lines.push(`## Findings (append-only ledger)`);
  for (const f of state.findings) {
    lines.push(`### ${f.id} (round ${f.round}, ${f.confidence}) ${f.claim}`);
    lines.push(`- evidence: ${f.evidence}`);
    if (f.files?.length) lines.push(`- files: ${f.files.join(", ")}`);
    lines.push(``);
  }
  if (state.gaps.length) {
    lines.push(`## Remaining gaps`);
    for (const g of state.gaps) lines.push(`- ${g}`);
  }
  return lines.join("\n");
}

// ---------- run lock (prevent double orchestrator instances on the same run) ----------
function acquireLock(runDir) {
  const lockFile = `${runDir}/.lock`;
  try {
    if (existsSync(lockFile)) {
      const lock = JSON.parse(readFileSync(lockFile, "utf8"));
      // stale lock: older than 2x round timeout (ms) with no heartbeat
      const staleMs = 2 * ROUND_MIN * 60000;
      if (Date.now() - (lock.heartbeat || 0) < staleMs) {
        console.error(`[fatal] run ${runDir} is already active (pid ${lock.pid}, heartbeat ${Math.round((Date.now() - lock.heartbeat) / 1000)}s ago). If this is wrong, delete ${lockFile}.`);
        process.exit(2);
      }
      log(`[warn] removing stale lock (pid ${lock.pid}, heartbeat ${Math.round((Date.now() - lock.heartbeat) / 1000)}s ago)`);
    }
    writeFileSync(lockFile, JSON.stringify({ pid: process.pid, started: new Date().toISOString(), heartbeat: Date.now() }), "utf8");
  } catch (e) {
    console.error(`[fatal] lock error: ${e.message}`);
    process.exit(2);
  }
}
function heartbeatLock(runDir) {
  try {
    const lockFile = `${runDir}/.lock`;
    if (existsSync(lockFile)) {
      const lock = JSON.parse(readFileSync(lockFile, "utf8"));
      lock.heartbeat = Date.now();
      writeFileSync(lockFile, JSON.stringify(lock), "utf8");
    }
  } catch {}
}
function releaseLock(runDir) {
  try { rmSync(`${runDir}/.lock`); } catch {}
}

// ---------- main ----------
async function main() {
  credsOrDie();
  const selfcheck = envSelfcheck();
  log(`rea-autopilot start. codex: ${selfcheck.codexVersion}${CREDS.model ? `, model: ${CREDS.model}` : ""}`);
  acquireLock(RUN_DIR);
  process.on("exit", () => releaseLock(RUN_DIR));
  process.on("SIGINT", () => { releaseLock(RUN_DIR); process.exit(130); });

  let state = loadState(RUN_DIR);
  if (!RESUME_ID || !isValidState(state)) {
    const ctx = await prep();
    const plan = await planRound(ctx);
    state = {
      run_id: RUN_ID,
      apk: `${WS}/target.apk`,
      apk_sha256: ctx.sha,
      package_name: ctx.pkgName,
      goal: GOAL,
      checklist: plan.checklist,
      findings: [],
      gaps: [],
      rounds: [],
      round: 0,
      next_round_focus: plan.first_round_focus,
      created_at: new Date().toISOString(),
    };
    saveState(RUN_DIR, state);
    log(`checklist frozen (${plan.checklist.length} items). first focus: ${plan.first_round_focus.slice(0, 120)}`);
  }

  let prevFp = null, lastFp = stateFingerprint(state);
  let noProgressStreak = 0;
  let strategyResetCount = 0;

  while (state.round < MAX_ROUNDS) {
    // round-level judge decides focus for the NEXT round after each analysis round
    state.round += 1;
    saveState(RUN_DIR, state);
    const focus = state.next_round_focus || state.goal;
    let strategyNote = "";
    if (strategyResetCount > 0) {
      strategyNote = `HARD DIRECTIVE: rounds 1-${state.round - 1} produced the existing findings, but the last 3 rounds yielded nothing new. The approach must change fundamentally. Reconsider the whole attack path - different artifacts, different tools (Unicorn emulation, frida-less static sim, format statistics), different entry points. ${judgeHintNote(LOGS, state.round)}`;
    } else if (noProgressStreak >= 1) {
      strategyNote = `No real progress last round. Try a materially different approach. ${judgeHintNote(LOGS, state.round)}`;
    }
    // agent cwd is WS; contract path for agent writes is WS/state.json.
    // Mirror orchestrator state in before the round, merge agent results back after.
    const ORCH_STATE = `${RUN_DIR}/state.json`;
    const AGENT_STATE = `${WS}/state.json`;
    copyFileSync(ORCH_STATE, AGENT_STATE);

    const res = await analysisRound(state, focus, strategyNote);
    heartbeatLock(RUN_DIR);

    // post-round: validate & normalize agent-written state (from WS)
    const agentState = loadState(WS);
    const prevFindings = state.findings;
    const merged = normalizeState({ ...agentState, round: state.round, rounds: state.rounds }, prevFindings);
    if (!isValidState(merged)) {
      log(`[warn] round ${state.round} produced no valid state update${res.timedOut ? " (timeout kill)" : ""} - attempting log recovery`);
      const rec = await recoverAndMerge(state, focus, `${LOGS}/round-${String(state.round).padStart(2, "0")}.stream.log`);
      state.rounds.push({ n: state.round, seconds: res.dur, exit: res.timedOut ? "timeout" : `exit${res.exitCode}`, new_findings: rec.recovered, recovered: true });
      log(`round ${state.round}: recovered ${rec.recovered} findings from stream log`);
      if (rec.recovered === 0) {
        state.next_round_focus = state.gaps[0] || `Re-approach: ${focus}`;
        noProgressStreak++;
      } else {
        saveState(RUN_DIR, state);
        noProgressStreak = 0;
      }
    } else {
      state = merged;
      const newFp = stateFingerprint(state);
      const progressed = newFp !== lastFp;
      const newFindings = state.findings.length - prevFindings.length;
      state.rounds.push({ n: state.round, seconds: res.dur, exit: res.timedOut ? "timeout" : `exit${res.exitCode}`, new_findings: newFindings });
      log(`round ${state.round}: new_findings=${newFindings}, progressed=${progressed}`);
      prevFp = lastFp; lastFp = newFp;
      noProgressStreak = progressed ? 0 : noProgressStreak + 1;
      saveState(RUN_DIR, state);
    }

    // persistent no-progress => STRATEGY RESET, not stop. The only hard stop is max-rounds.
    if (noProgressStreak >= 3) {
      log(`[strategy-reset] ${noProgressStreak} rounds without real progress - resetting streak, next round must change approach fundamentally`);
      noProgressStreak = 0;
      strategyResetCount += 1;
      state.strategy_resets = state.strategy_resets || [];
      state.strategy_resets.push({ round: state.round, reset_no: strategyResetCount });
      saveState(RUN_DIR, state);
    }

    // judge between rounds (skip after final round)
    if (state.round < MAX_ROUNDS) {
      const verdict = await judgeRound(state, { prev: prevFp, last: lastFp });
      if (verdict.all_met) { log("[stop] judge: all checklist items met"); break; }
      if (verdict.strategy_hint) writeFileSync(`${LOGS}/strategy-hint-r${state.round + 1}.txt`, verdict.strategy_hint, "utf8");
      state.next_round_focus = verdict.next_round_focus || state.gaps[0] || state.goal;
      saveState(RUN_DIR, state);
      log(`next focus: ${state.next_round_focus.slice(0, 120)}`);
    }
  }

  writeFileSync(`${RUN_DIR}/findings.md`, renderReport(state), "utf8");
  saveState(RUN_DIR, state);
  log(`=== DONE: ${RUN_DIR}/findings.md ===`);
  console.log(`\n[ok] findings: ${RUN_DIR}/findings.md`);
  // Hard exit: codex exec / spawn wrappers can leave a pipe or timer handle open,
  // which keeps the event loop alive forever after the run is finished. That also
  // means process.on("exit") never fires and .lock is never released, so any
  // external watcher waiting on the lock hangs until it is killed by hand.
  releaseLock(RUN_DIR);
  process.exit(0);
}

function judgeHintNote(logsDir, upcomingRound) {
  const p = `${logsDir}/strategy-hint-r${upcomingRound}.txt`;
  try { return readFileSync(p, "utf8").slice(0, 600); } catch { return ""; }
}

main().catch((e) => { console.error(`[fatal] ${e.message}`); process.exit(1); });
