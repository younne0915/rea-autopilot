// state.json read/write/hash helpers for the autopilot loop.
import { existsSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { createHash } from "node:crypto";

export function loadState(runDir) {
  const p = `${runDir}/state.json`;
  if (!existsSync(p)) return null;
  try {
    return JSON.parse(readFileSync(p, "utf8"));
  } catch (e) {
    return { _corrupt: true, _error: String(e) };
  }
}

export function saveState(runDir, state) {
  state.updated_at = new Date().toISOString();
  writeFileSync(`${runDir}/state.json`, JSON.stringify(state, null, 2), "utf8");
}

export function stateFingerprint(state) {
  // fingerprint only the content that matters for progress detection
  const core = JSON.stringify({
    findings: state.findings || [],
    checklist: (state.checklist || []).map((c) => [c.id, c.status, c.evidence]),
    gaps: state.gaps || [],
  });
  return createHash("sha256").update(core).digest("hex").slice(0, 16);
}

export function isValidState(state) {
  return (
    state &&
    !state._corrupt &&
    Array.isArray(state.checklist) &&
    Array.isArray(state.findings) &&
    Array.isArray(state.gaps)
  );
}

/**
 * Normalize/repair agent-written state so orchestrator logic never crashes.
 * Keeps unknown fields; enforces required arrays and finding shape.
 */
export function normalizeState(state, prevFindings = []) {
  if (!state || state._corrupt || typeof state !== "object") return null;
  const known = new Set(prevFindings.map((f) => f.id));
  state.checklist = Array.isArray(state.checklist) ? state.checklist : [];
  state.findings = Array.isArray(state.findings) ? state.findings : prevFindings;
  state.gaps = Array.isArray(state.gaps) ? state.gaps : [];
  state.rounds = Array.isArray(state.rounds) ? state.rounds : [];
  // checklist items must keep ids; agent may only edit status/evidence
  state.checklist = state.checklist.map((c, i) => ({
    id: c.id || `C${i + 1}`,
    desc: String(c.desc || c.description || "").slice(0, 500),
    required_evidence: String(c.required_evidence || "").slice(0, 500),
    status: c.status === "met" ? "met" : "pending",
    evidence: typeof c.evidence === "string" ? c.evidence.slice(0, 2000) : "",
  }));
  // merge new findings (by id) with previous ones
  const merged = [...prevFindings];
  for (const f of state.findings || []) {
    if (!f || typeof f !== "object") continue;
    const id = f.id || `F${merged.length + 1}`;
    if (known.has(f.id) && merged.some((m) => m.id === id)) {
      const idx = merged.findIndex((m) => m.id === id);
      merged[idx] = { ...merged[idx], ...f };
    } else {
      merged.push({
        id,
        round: Number(f.round) || 0,
        claim: String(f.claim || "").slice(0, 2000),
        evidence: String(f.evidence || "").slice(0, 3000),
        files: Array.isArray(f.files) ? f.files.map(String).slice(0, 20) : [],
        confidence: ["high", "medium", "low"].includes(f.confidence) ? f.confidence : "medium",
      });
    }
  }
  state.findings = merged;
  return state;
}

export function fileAgeMs(p) {
  try { return Date.now() - statSync(p).mtimeMs; } catch { return Infinity; }
}
