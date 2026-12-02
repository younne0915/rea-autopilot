# Task: turn the reversing goal into a frozen verification checklist

You are the planner of an APK reverse-engineering pipeline. There is no human. Do not ask anything. Output ONLY the JSON described below.

## Reversing goal (from the user)

{{GOAL}}

## Known context

- APK: {{APK_PATH}} (package: {{PACKAGE_NAME}}, SHA-256: {{APK_SHA256}})
- You may skim `{{JADX_SRC_DIR}}` and `{{EVIDENCE_DIR}}` if needed, but do NOT start the full investigation - other rounds will do it.

## Output contract

Return ONLY a JSON object, no markdown fences, no commentary:

```json
{
  "checklist": [
    {
      "id": "C1",
      "desc": "one specific question this checklist item settles",
      "required_evidence": "what concrete proof marks it met (e.g. 'class name + method name + the exact condition checked')"
    }
  ],
  "first_round_focus": "the single most valuable question to answer first"
}
```

Rules:
- 3 to 8 items. Each item must be independently verifiable from static analysis of the APK.
- Order by dependency: groundwork first, final synthesis last.
- If the goal is vague, interpret it into the most probable concrete questions - do NOT refuse, do NOT ask for clarification.
