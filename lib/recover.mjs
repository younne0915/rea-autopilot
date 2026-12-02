// recover.mjs: salvage findings from a round's stream log when the agent
// failed to checkpoint into state.json before being killed.
import { readFileSync } from "node:fs";
import { codexExecRound } from "./rea.mjs";
import { extractJsonBlock } from "./jsonl.mjs";

const PROMPT_TPL = `# Task: salvage discoveries from a killed analysis round's work log

You are the recovery pass of an APK reverse-engineering pipeline. The analysis agent worked on the log below but was killed before (or without) writing its findings to state.json. Your job: extract every CONCRETE discovery the agent established in this log, so the next round can continue from it.

No human exists. Do not ask anything. Output ONLY the JSON described below.

## What the round was asked to focus on

{{FOCUS}}

## Already-known findings (do NOT repeat these; extract only NEW facts)

{{KNOWN_FINDINGS}}

## Work log (tail of the agent's stream; shell commands and their outputs)

{{LOG_TAIL}}

## Output contract

Return ONLY a JSON object, no markdown fences, no commentary:

{
  "findings": [ { "claim": "one specific established fact", "evidence": "concrete citation: file/class/method/constant/command output that proves it", "confidence": "high|medium|low" } ],
  "gaps": [ "what remains unknown, newly learned from this log" ],
  "checklist_updates": [ { "id": "C1", "status": "met|unmet", "evidence": "why" } ]
}

Rules:
- Extract only facts the log actually supports (command output, decompiled code, constants read). No speculation.
- Include negative results ("X does not decrypt the sections", "label Y tested and failed") - they save the next round real time.
- Include intermediate-but-durable facts: formats decoded, addresses mapped, keys/constants observed, file structures, working commands and their parameters.
- 0 findings is a valid answer if the log shows nothing concrete.
- checklist_updates: only for checklist items that the log clearly settles.
`;

export async function recoverFromLog({ streamLogFile, focus, knownFindings, creds, cwd, logsDir, roundNo }) {
  let log = "";
  try { log = readFileSync(streamLogFile, "utf8"); } catch { return null; }
  if (log.length < 20000) return null; // agent barely did anything - real no-progress
  // strip control chars, keep the most recent 120KB
  const tail = log.slice(-120000).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, "");
  const prompt = PROMPT_TPL
    .replace("{{FOCUS}}", focus.slice(0, 500))
    .replace("{{KNOWN_FINDINGS}}", knownFindings.slice(-15).map((f) => `- ${f.claim}`).join("\n") || "(none)")
    .replace("{{LOG_TAIL}}", tail);
  const out = `${logsDir}/recover-r${roundNo}.last.md`;
  const r = await codexExecRound({
    promptText: prompt, cwd, outputLastFile: out, effort: "low", timeoutMs: 6 * 60000,
    sandbox: "read-only", creds,
  });
  const last = r.output || "";
  const parsed = extractJsonBlock(last);
  if (!parsed || !Array.isArray(parsed.findings)) return null;
  return parsed;
}
