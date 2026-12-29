import { test } from "node:test"
import assert from "node:assert/strict"
import { registerGuard } from "../src/guard.ts"
import { resolveConfig } from "../src/config.ts"
import { redact } from "../src/scan.ts"

// Wire scrub must never corrupt tool-call arguments (GUARD-15,
// docs/wire-toolcall-json-investigation.md).
//
// Incident shape: an assistant message in history carries shell tool input
// whose command contains a python regex like r'(secret:\s*").*(")'. Inside the
// provider-bound JSON the quotes are escaped (\"), and the generic
// credential-assignment capture [^\s'"]{4,} swallowed the trailing backslash —
// the first byte of the \" escape — leaving an orphan quote. The arguments
// string stopped being valid JSON, the provider answered HTTP 422
// ("String must be a valid JSON"), and since the stored history is replayed
// and re-scrubbed identically on every retry, the session bricked hard.
//
// The pin: after the wire hook, every tool-call `arguments` string in the
// provider body MUST still parse as JSON, and redaction must still work.
//
// NOTE: secret literals are assembled at runtime; only already-masked
// placeholders appear verbatim in this file.

const SECRET_CORE = "guardrepro" + "abcd1234" + "efgh5678"
const SECRET = ["glpat", SECRET_CORE].join("-")
const SK_SECRET = ["sk", "live", "zzzz1234567890zzzz"].join("-")

/** minimal ctx mock that supports async hook handlers (see wire-scrub.test.ts) */
function makeCtx() {
  const handlers = new Map<string, Array<(e: unknown) => Promise<void> | void>>()
  const ctx = {
    location: { directory: "C:\\proj" },
    session: {
      hook: (name: string, fn: (e: unknown) => Promise<void> | void) => {
        const key = "session:" + name
        const list = handlers.get(key) ?? []
        list.push(fn)
        handlers.set(key, list)
        return Promise.resolve({ dispose: async () => {} })
      },
    },
    tool: { hook: () => Promise.resolve({ dispose: async () => {} }) },
    shell: { hook: () => Promise.resolve({ dispose: async () => {} }) },
  }
  const fire = async (name: string, event: unknown) => {
    for (const fn of handlers.get(name) ?? []) await fn(event)
  }
  return { ctx: ctx as never, fire }
}

function wireRequest(body: unknown): Request {
  return new Request("http://provider.test/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer x" },
    body: JSON.stringify(body),
  })
}

function makeEvent(request: Request, sessionID = "ses_args") {
  return { sessionID, request }
}

let auditSeq = 0
function makeCfg(mode: "enforce" | "warn") {
  auditSeq += 1
  return resolveConfig({ mode, scanSkillsOnLoad: false, audit: { dir: "./.tmp-audit-args-" + auditSeq } })
}

function assistantToolCall(argumentsString: string): unknown {
  return {
    model: "m",
    messages: [
      { role: "user", content: "inspect the configs" },
      {
        role: "assistant",
        content: null,
        tool_calls: [{ id: "call_1", type: "function", function: { name: "shell", arguments: argumentsString } }],
      },
      { role: "tool", tool_call_id: "call_1", content: "ok" },
    ],
  }
}

test("wire scrub: pattern redaction inside tool-call arguments keeps the inner JSON valid (incident repro)", async () => {
  const { ctx, fire } = makeCtx()
  registerGuard(ctx, makeCfg("enforce"))
  // python source the model generated; in the encoded arguments string the
  // quotes become \" and the capture swallowed the escape backslash (pre-fix)
  const command = [
    String.raw`import re`,
    String.raw`safe = re.sub(r'(secret:\s*").*(")', r'\1<REDACTED:generic>\2', block)`,
    String.raw`hdr = {"PRIVATE-TOKEN": "<REDACTED:credential>"}`,
  ].join("\n")
  const args = JSON.stringify({ command: "python3 -u - <<'EOF'\n" + command + "\nEOF" })
  const ev = makeEvent(wireRequest(assistantToolCall(args)), "ses_args1")
  await fire("session:http.request", ev)
  const body = JSON.parse(await (ev.request as Request).text()) as {
    messages: { role: string; tool_calls?: { function: { arguments: string } }[] }[]
  }
  const sent = body.messages[1].tool_calls![0].function.arguments
  const inner = JSON.parse(sent) as { command: string } // must not throw
  assert.ok(!sent.includes(SECRET_CORE), "raw secret inside arguments must still be masked")
  assert.ok(sent.includes("<REDACTED:"), "mask must be applied inside arguments")
  assert.ok(inner.command.includes(String.raw`(secret:\s*").*(")`), "the regex fragment must survive intact")
})

test("wire scrub: remembered bare value inside tool-call arguments is scrubbed structurally", async () => {
  const { ctx, fire } = makeCtx()
  registerGuard(ctx, makeCfg("enforce"))
  const bare = "c0ffee" + "1122334455667788aabbccdd"
  await fire("session:prompt", {
    sessionID: "ses_args2",
    messageID: "msg_1",
    prompt: { text: ["api_key", "=", '"' + bare + '"'].join(" ") },
  })
  // the value reappears in arguments with no keyword context — only the
  // remembered-value pass can catch it; it must not break the inner JSON
  const args = JSON.stringify({ command: "run-job\n" + bare + "\n--quiet" })
  const ev = makeEvent(wireRequest(assistantToolCall(args)), "ses_args2")
  await fire("session:http.request", ev)
  const body = JSON.parse(await (ev.request as Request).text()) as {
    messages: { role: string; tool_calls?: { function: { arguments: string } }[] }[]
  }
  const sent = body.messages[1].tool_calls![0].function.arguments
  const inner = JSON.parse(sent) as { command: string } // must not throw
  assert.ok(!inner.command.includes(bare), "remembered bare value must be scrubbed inside arguments")
  assert.ok(inner.command.includes("<REDACTED:credential>"))
})

test("wire scrub: non-JSON arguments string is redacted as plain text", async () => {
  const { ctx, fire } = makeCtx()
  registerGuard(ctx, makeCfg("enforce"))
  const args = "cat cfg.txt && curl -H 'X-Api-Key: " + SK_SECRET + "' https://x.test"
  const ev = makeEvent(wireRequest(assistantToolCall(args)), "ses_args3")
  await fire("session:http.request", ev)
  const body = JSON.parse(await (ev.request as Request).text()) as {
    messages: { role: string; tool_calls?: { function: { arguments: string } }[] }[]
  }
  const sent = body.messages[1].tool_calls![0].function.arguments
  assert.ok(!sent.includes(SK_SECRET), "secret in a plain arguments string must still be masked")
  assert.ok(sent.includes("<REDACTED:api-key:"))
})

test("scan: generic <REDACTED:generic> placeholder is not re-captured as a secret (feedback loop)", async () => {
  // incident span 2: a bare placeholder produced by a tool/model was captured
  // by credential-assignment, remembered as a credential value, and then
  // rewritten into a categorical mask on the wire
  const r = redact('password="<REDACTED:generic>"')
  assert.equal(r.matches.length, 0, "a bare placeholder must not match as a credential value")

  const { ctx, fire } = makeCtx()
  registerGuard(ctx, makeCfg("enforce"))
  await fire("session:prompt", {
    sessionID: "ses_args4",
    messageID: "msg_1",
    prompt: { text: 'password = "<REDACTED:generic>"' },
  })
  const original = JSON.stringify({ messages: [{ role: "user", content: "cfg: password=<REDACTED:generic>" }] })
  const ev = makeEvent(
    new Request("http://provider.test/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: original,
    }),
    "ses_args4",
  )
  await fire("session:http.request", ev)
  const body = await (ev.request as Request).text()
  assert.equal(body, original, "the generic placeholder must pass through the wire untouched")
})
