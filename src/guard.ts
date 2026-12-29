import { Error as ToolError } from "@opencode/plugin/promise/tool"
import type { Plugin } from "@opencode/plugin"
import { createHash } from "node:crypto"
import { spawn } from "node:child_process"
import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs"
import { homedir } from "node:os"
import { isAbsolute, join } from "node:path"
import { activePatterns, type Pattern } from "./patterns.ts"
import { redact, redactEnvValue, scan, type ScanOptions } from "./scan.ts"
import { isPathBlocked, isPathExempt, isPathWriteProtected } from "./glob.ts"
import type { GuardConfig } from "./config.ts"
import { appendAudit, type AuditEvent } from "./audit.ts"
import { scanSkillDir } from "./skillcheck.ts"
import { checkInstall, isNpmInstall, extractNpmPrefix, expandShellVars, parseAuditReport } from "./deps.ts"

type Ctx = Plugin.Context

const PATH_KEY = /^(filePath|path|file|directory|dir|folder|uri)$/i
const WRITE_TOOLS = new Set(["write", "edit", "patch"])
const SHELL_TOOLS = new Set(["shell", "bash"])
/** never rewrite these (matching anchors must stay byte-identical to the file) */
const SKIP_REDACT_KEYS = new Set(["oldString", "old_string", "oldText"])

function audit(cfg: GuardConfig, ev: AuditEvent): void {
  if (!cfg.audit.enabled) return
  appendAudit(cfg.audit.dir, ev)
}

function veto(message: string): never {
  throw new ToolError({ message })
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v)
}

function keepValue(key: string): boolean {
  return SKIP_REDACT_KEYS.has(key) || PATH_KEY.test(key)
}

/**
 * GUARD-9 second pass companion (docs/wire-toolcall-json-investigation.md):
 * a string that looks like an embedded JSON document (tool-call `arguments`
 * is provider-parsed JSON). Pattern substitution directly on the ENCODED form
 * can swallow an escape boundary — `credential-assignment` matched
 * `secret:` + `\s*\` in an encoded python snippet, the captured trailing `\`
 * was the first half of a `\"` escape, and the mask left an orphan quote:
 * `JSON.parse(arguments)` failed with HTTP 422 on every retry, bricking the
 * session. Such strings are redacted on the DECODED value and re-stringified,
 * which keeps validity by construction. A cheap first-char check avoids
 * parsing every long string.
 */
function tryParseJsonContainer(s: string): Record<string, unknown> | unknown[] | undefined {
  const t = s.trimStart()
  if (!(t.startsWith("{") || t.startsWith("["))) return undefined
  try {
    const v: unknown = JSON.parse(s)
    return isRecord(v) || Array.isArray(v) ? v : undefined
  } catch {
    return undefined
  }
}

/** one mutable `arguments` string, addressable through its parent record */
interface ArgSlot {
  parent: Record<string, unknown>
  original: string
}

/** Collect every `arguments` string slot in the parsed body (pre-mutation snapshot). */
function collectArgSlots(value: unknown, out: ArgSlot[] = []): ArgSlot[] {
  if (Array.isArray(value)) {
    for (const v of value) collectArgSlots(v, out)
  } else if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (k === "arguments" && typeof v === "string") out.push({ parent: value, original: v })
      else collectArgSlots(v, out)
    }
  }
  return out
}

/**
 * Recursively count (and optionally mask) secret matches in string values.
 * Skips match-anchors and path-like keys (paths are policy-checked, not rewritten).
 * When `cats` is given, the matched categories are collected into it.
 */
function deepRedact(value: unknown, patterns: readonly Pattern[], mutate: boolean, skipKey?: string, opts?: ScanOptions, cats?: Set<string>): number {
  if (typeof value === "string") {
    if (skipKey && keepValue(skipKey)) return 0
    const r = redact(value, patterns, opts)
    for (const m of r.matches) cats?.add(m.category)
    return r.matches.length
  }
  if (Array.isArray(value)) {
    let n = 0
    for (let i = 0; i < value.length; i++) n += deepRedact(value[i], patterns, mutate, undefined, opts, cats)
    return n
  }
  if (isRecord(value)) {
    let n = 0
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string") {
        // embedded JSON (tool-call arguments) is redacted decoded + re-stringified
        // (see tryParseJsonContainer for the 422 incident this prevents)
        if (k === "arguments") {
          const inner = tryParseJsonContainer(v)
          if (inner !== undefined) {
            const c = deepRedact(inner, patterns, mutate, undefined, opts, cats)
            if (mutate && c > 0) value[k] = JSON.stringify(inner)
            n += c
            continue
          }
        }
        if (!keepValue(k)) {
          const r = redact(v, patterns, opts)
          if (r.matches.length > 0) {
            if (mutate) value[k] = r.text
            for (const m of r.matches) cats?.add(m.category)
            n += r.matches.length
          }
        }
      } else {
        n += deepRedact(v, patterns, mutate, k, opts, cats)
      }
    }
    return n
  }
  return 0
}

/**
 * GUARD-9 second pass: literal replacement of remembered secret values.
 * Patterns cannot see a bare value without its `key=` context, nor a request
 * body serialized from a copy taken before the admission-path mask — but a
 * literal value match covers both. Runs on the parsed body, so provider-side
 * `\uXXXX` escapes are already decoded; the JSON-escaped form (JSON inside a
 * JSON string) is matched separately. The replacement is always the full
 * `<REDACTED:category>` mask: the wire is the last resort and must not
 * reproduce even a keepLast fragment.
 */
function wireValueForms(entries: readonly RememberedValue[]): { form: string; category: string }[] {
  const out: { form: string; category: string }[] = []
  for (const e of entries) {
    out.push({ form: e.value, category: e.category })
    const esc = JSON.stringify(e.value).slice(1, -1)
    if (esc !== e.value) out.push({ form: esc, category: e.category })
  }
  return out
}

function scrubRemembered(s: string, forms: readonly { form: string; category: string }[], mutate: boolean, cats: Set<string>): { text: string; n: number } {
  let out = s
  let n = 0
  for (const f of forms) {
    const mask = `<REDACTED:${f.category}>`
    let idx = out.indexOf(f.form)
    while (idx !== -1) {
      cats.add(f.category)
      n++
      if (mutate) {
        out = out.slice(0, idx) + mask + out.slice(idx + f.form.length)
        idx = out.indexOf(f.form, idx + mask.length)
      } else {
        idx = out.indexOf(f.form, idx + f.form.length)
      }
    }
  }
  return { text: out, n }
}

/** Recursively scrub string values of a parsed body by remembered values. */
function deepScrubValues(value: unknown, forms: readonly { form: string; category: string }[], mutate: boolean, cats: Set<string>): number {
  if (forms.length === 0) return 0
  if (Array.isArray(value)) {
    let n = 0
    for (let i = 0; i < value.length; i++) {
      const v = value[i]
      if (typeof v === "string") {
        const r = scrubRemembered(v, forms, mutate, cats)
        if (r.n > 0) {
          n += r.n
          if (mutate) value[i] = r.text
        }
      } else if (v && typeof v === "object") {
        n += deepScrubValues(v, forms, mutate, cats)
      }
    }
    return n
  }
  if (isRecord(value)) {
    let n = 0
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string") {
        // embedded JSON is scrubbed on the decoded tree too — a raw remembered
        // value containing `\` could otherwise split a `\\` escape pair in the
        // encoded form (same 422 class as the pattern pass)
        if (k === "arguments") {
          const inner = tryParseJsonContainer(v)
          if (inner !== undefined) {
            const c = deepScrubValues(inner, forms, mutate, cats)
            if (mutate && c > 0) value[k] = JSON.stringify(inner)
            n += c
            continue
          }
        }
        const r = scrubRemembered(v, forms, mutate, cats)
        if (r.n > 0) {
          n += r.n
          if (mutate) value[k] = r.text
        }
      } else if (v && typeof v === "object") {
        n += deepScrubValues(v, forms, mutate, cats)
      }
    }
    return n
  }
  return 0
}

/** Collect strings stored under path-like keys. */
function pathStrings(value: unknown, out: string[] = []): string[] {
  if (Array.isArray(value)) {
    for (const v of value) pathStrings(v, out)
    return out
  }
  if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string" && PATH_KEY.test(k)) out.push(v)
      else pathStrings(v, out)
    }
  }
  return out
}

/** Extract target paths from unified-diff ---/+++ headers in patch text. */
function patchPaths(text: string): string[] {
  const out: string[] = []
  for (const line of text.split("\n")) {
    const m = /^(?:---|\+\+\+)\s+"?([^\s"]+)"?/.exec(line)
    if (m && m[1] !== "/dev/null") out.push(m[1].replace(/^[ab]\//, ""))
  }
  return out
}

function commandTokens(command: string): string[] {
  return command
    .split(/[\s"'`;&|()<>]+/)
    .flatMap((t) => t.split("="))
    .map((t) => t.replace(/^[<>]+/, ""))
    .filter((t) => t.length > 0)
}

function checkCommandPaths(command: string, cfg: GuardConfig): string | undefined {
  // limitation: ~, $VAR and shell globs are not expanded here — the runtime
  // shell may still resolve them to blocked paths. Tracked as a known gap.
  for (const token of commandTokens(command)) {
    if (isPathBlocked(token, cfg)) return token
  }
  return undefined
}

function categoriesOf(matches: readonly { category: string }[]): string[] {
  return [...new Set(matches.map((m) => m.category))].sort()
}

function uriToPath(uri: string): string | undefined {
  if (!uri.startsWith("file://")) return undefined
  const raw = uri.slice("file://".length)
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

/** recent deps-audit dedup: tool.before and shell.create.before both see the same command */
const DEPS_AUDIT_TTL_MS = 2000
// module-level on purpose: TTL-bounded audit noise filter, carries no per-location state
const depsAuditRecent = new Map<string, number>()

/**
 * GUARD-9 (docs/guard-9-investigation.md): values the guard has already masked
 * on admission paths (prompt, context, tool results) can still reach the
 * provider request — as an in-memory copy serialized before the mask was
 * applied (2026-11-17 incident: the persisted message was masked from creation,
 * yet the model echoed the raw key), or in a form the patterns do not
 * recognize (a bare key on its own line, reproduced on v2.2.5). The wire layer
 * keeps those raw values per session and scrubs the request body by literal
 * value, independent of any pattern. In-memory only, TTL-bounded; the values
 * are never persisted or logged — the audit records categories and counts.
 */
const REMEMBER_TTL_MS = 6 * 60 * 60 * 1000
const REMEMBER_MAX_PER_SESSION = 64
const REMEMBER_MIN_LEN = 8
const REMEMBER_MAX_LEN = 4096
const REMEMBER_MAX_SESSIONS = 128
interface RememberedValue {
  value: string
  category: string
  ts: number
}
const rememberedValues = new Map<string, RememberedValue[]>()
// module-level on purpose: keyed by globally-unique session IDs (a session belongs
// to exactly one location), and the wire scrub is safer when it sees more values;
// per-location cleanup intentionally does NOT clear it

function rememberValues(sessionID: string | undefined, matches: readonly { raw: string; category: string }[]): void {
  if (!sessionID || matches.length === 0) return
  const now = Date.now()
  let list = rememberedValues.get(sessionID)
  if (!list) {
    // opportunistic sweep of dead sessions; bounded memory, no timers
    if (rememberedValues.size >= REMEMBER_MAX_SESSIONS) {
      for (const [sid, l] of rememberedValues) {
        if (l.every((x) => now - x.ts >= REMEMBER_TTL_MS)) rememberedValues.delete(sid)
      }
      if (rememberedValues.size >= REMEMBER_MAX_SESSIONS) rememberedValues.delete(rememberedValues.keys().next().value as string)
    }
    list = []
    rememberedValues.set(sessionID, list)
  }
  for (const m of matches) {
    // wire scrub targets secrets; PII masks (emails, names) are a privacy
    // concern, not exfiltration — remembering them only widens the
    // false-positive surface on the wire
    if (m.category.startsWith("pii")) continue
    if (m.raw.length < REMEMBER_MIN_LEN || m.raw.length > REMEMBER_MAX_LEN) continue
    const seen = list.find((x) => x.value === m.raw)
    if (seen) {
      seen.ts = now
      continue
    }
    list.push({ value: m.raw, category: m.category, ts: now })
  }
  while (list.length > REMEMBER_MAX_PER_SESSION) list.shift()
}

function rememberedFor(sessionID: string | undefined): RememberedValue[] {
  if (!sessionID) return []
  const list = rememberedValues.get(sessionID)
  if (!list) return []
  const now = Date.now()
  const fresh = list.filter((x) => now - x.ts < REMEMBER_TTL_MS)
  if (fresh.length === 0) {
    rememberedValues.delete(sessionID)
    return []
  }
  if (fresh.length !== list.length) rememberedValues.set(sessionID, fresh)
  return fresh
}

/** post-audit: give the install ~60s to finish, then npm audit in the project dir (warn-only) */
const POST_AUDIT_DELAY_MS = 60_000
const POST_AUDIT_TIMEOUT_MS = 120_000
/** don't stack audits for the same project dir (a burst of installs schedules one audit) */
const postAuditRecent = new Map<string, number>()
const POST_AUDIT_DEDUP_MS = 5 * 60_000

/** install target dir for the post-audit: --prefix wins, resolved against the base dir when relative */
function auditDirFor(command: string, baseDir: string): string {
  try {
    const prefix = extractNpmPrefix(command)
    if (!prefix) return baseDir
    const expanded = expandShellVars(prefix)
    return isAbsolute(expanded) ? expanded : join(baseDir, expanded)
  } catch {
    return baseDir
  }
}

let cachedNpmCmd: string | undefined
/** absolute npm.cmd path when findable (the service host env may lack System32/nodejs in PATH) */
function npmCmdPath(): string {
  if (cachedNpmCmd !== undefined) return cachedNpmCmd
  cachedNpmCmd = "npm.cmd"
  try {
    const candidates: string[] = []
    for (const dir of (process.env.PATH ?? "").split(";")) {
      if (dir) candidates.push(join(dir, "npm.cmd"))
    }
    // well-known install locations (nodejs ships node.exe next to npm.cmd, so a stripped PATH is fine)
    const pf = process.env.ProgramFiles ?? "C:\\Program Files"
    const local = process.env.LOCALAPPDATA ?? ""
    const roaming = process.env.APPDATA ?? ""
    candidates.push(join(pf, "nodejs", "npm.cmd"))
    if (local) candidates.push(join(local, "Programs", "nodejs", "npm.cmd"))
    if (roaming) candidates.push(join(roaming, "npm", "npm.cmd"))
    for (const candidate of candidates) {
      try {
        if (existsSync(candidate)) {
          cachedNpmCmd = candidate
          break
        }
      } catch {}
    }
  } catch {}
  return cachedNpmCmd
}

/** npm audit invocation: prefer node.exe + npm-cli.js (plain exe, no cmd/quoting); cmd.exe host as fallback */
function npmAuditRunner(): { cmd: string; args: string[] } {
  if (process.platform !== "win32") return { cmd: "npm", args: ["audit", "--json"] }
  const bases: string[] = []
  for (const dir of (process.env.PATH ?? "").split(";")) {
    if (dir) bases.push(dir)
  }
  const pf = process.env.ProgramFiles ?? "C:\\Program Files"
  const local = process.env.LOCALAPPDATA ?? ""
  bases.push(join(pf, "nodejs"))
  if (local) bases.push(join(local, "Programs", "nodejs"))
  for (const base of bases) {
    const node = join(base, "node.exe")
    const cli = join(base, "node_modules", "npm", "bin", "npm-cli.js")
    try {
      if (existsSync(node) && existsSync(cli)) {
        return { cmd: node, args: [cli, "audit", "--json"] }
      }
    } catch {}
  }
  // last resort: cmd.exe host with whatever npm.cmd we can find
  const sysRoot = process.env.SystemRoot ?? process.env.windir ?? "C:\\Windows"
  return {
    cmd: join(sysRoot, "System32", "cmd.exe"),
    args: ["/d", "/s", "/c", `${npmCmdPath()} audit --json`],
  }
}

function schedulePostAudit(command: string, cwd: string, cfg: GuardConfig): void {  try {
    if (!isNpmInstall(command)) return
    const last = postAuditRecent.get(cwd)
    if (last && Date.now() - last < POST_AUDIT_DEDUP_MS) return
    postAuditRecent.set(cwd, Date.now())
    if (postAuditRecent.size > 100) postAuditRecent.clear()
    // breadcrumb: an allowed install is booked for auditing (useful trail on its own)
    audit(cfg, {
      ts: new Date().toISOString(),
      kind: "deps",
      categories: ["audit-scheduled"],
      count: 1,
      action: "warn",
      detail: cwd,
    })
    const timer = setTimeout(() => {
      try {
        const runner = npmAuditRunner()
        const child = spawn(runner.cmd, runner.args, {
          cwd,
          windowsHide: true,
        })
        let stdout = ""
        child.stdout?.on("data", (d: Buffer) => {
          stdout += d.toString()
        })
        child.on("error", (err: Error) => {
          // permanent visibility: a failed audit spawn is itself audited
          audit(cfg, {
            ts: new Date().toISOString(),
            kind: "deps",
            categories: ["audit-error"],
            count: 1,
            action: "warn",
            detail: String(err?.message ?? err).slice(0, 200),
          })
        })
        // built-in spawn timeout only kills the win32 wrapper — enforce our own
        let closed = false
        const killer = setTimeout(() => {
          try {
            if (closed) return
            if (process.platform === "win32") {
              if (child.pid === undefined) return
              const sysRoot = process.env.SystemRoot ?? process.env.windir ?? "C:\\Windows"
              const taskkill = join(sysRoot, "System32", "taskkill.exe")
              spawn(taskkill, ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true }).on("error", () => {})
            } else {
              child.kill("SIGTERM")
            }
          } catch {}
        }, POST_AUDIT_TIMEOUT_MS)
        killer.unref?.()
        child.on("close", (code: number | null) => {
          try {
            closed = true
            clearTimeout(killer)
            if (!stdout.trim()) {
              // visibility: the audit ran but produced nothing (broken runner env, missing npm, ...)
              audit(cfg, {
                ts: new Date().toISOString(),
                kind: "deps",
                categories: ["audit-error"],
                count: 1,
                action: "warn",
                detail: `empty stdout, code=${code}, bun=${"bun" in process.versions}, runner=${runner.cmd}`,
              })
              return
            }
            // partial JSON after a forced kill simply fails to parse — dropped, by design
            const report = parseAuditReport(stdout)
            if (!report || report.total === 0) return
            const sev = Object.entries(report.severities)
              .map(([k, v]) => `${k}:${v}`)
              .join(" ")
            audit(cfg, {
              ts: new Date().toISOString(),
              kind: "deps",
              categories: ["audit-vulnerability"],
              count: report.total,
              action: "warn",
              severities: report.severities,
            })
            console.warn(`guard: npm audit в ${cwd} — ${report.total} уязвимостей (${sev}), детали в аудите`)
          } catch {
            // never crash the plugin over a post-audit result
          }
        })
        child.unref?.()
      } catch (e) {
        audit(cfg, {
          ts: new Date().toISOString(),
          kind: "deps",
          categories: ["audit-error"],
          count: 1,
          action: "warn",
          detail: "timer: " + String(e).slice(0, 200),
        })
      }
    }, POST_AUDIT_DELAY_MS)
    timer.unref?.()
  } catch {
    // never crash the hook
  }
}

export function registerGuard(ctx: Ctx, cfg: GuardConfig): () => Promise<void> {
  // GUARD-13 (docs/npm-token-investigation.md, upstream anomalyco/opencode#66299):
  // hook registrations must be PER INSTANCE. The plugin module is loaded once per
  // server process, and every location runs setup against that same module — a
  // module-level array here made any location's cleanup (e.g. idle eviction)
  // dispose every other location's hooks: the evicted location's cleanup emptied
  // the shared array via splice(0), the still-loaded locations never re-setup,
  // and their prompt hooks died silently. dedupe maps below stay module-level on
  // purpose: they are TTL-bounded noise filters and wire-scrub memory keyed by
  // globally-unique session IDs, not per-location registrations.
  const tracked: { dispose(): Promise<void> }[] = []
  const trackHook = (reg: Promise<{ dispose(): Promise<void> }>): void => {
    void reg.then(
      (r) => tracked.push(r),
      (err) => console.error("guard: hook registration failed", err),
    )
  }
  const patterns = activePatterns(cfg.disabledPatterns)
  const scanOpts = { piiEmailAllowDomains: cfg.piiEmailAllowDomains }
  const now = () => new Date().toISOString()

  // --- startup scan of installed skills (warn-only, never blocks plugin load) ---
  if (cfg.scanSkillsOnLoad) {
    try {
      const dir = join(homedir(), ".config", "opencode", "skills")
      const findings = scanSkillDir(dir, patterns, cfg.exemptSkills, scanOpts)
      // hot-reload: skip re-audit when the findings summary is unchanged
      const hash = createHash("sha256").update(JSON.stringify(findings)).digest("hex")
      const marker = join(cfg.audit.dir, "guard-skillscan.state")
      let prev: string | null = null
      try {
        prev = readFileSync(marker, "utf8")
      } catch {
        prev = null
      }
      if (prev !== hash) {
        try {
          mkdirSync(cfg.audit.dir, { recursive: true })
          writeFileSync(marker, hash, "utf8")
        } catch {
          // state file is best-effort
        }
        for (const f of findings) {
          audit(cfg, { ts: now(), kind: "skill", categories: f.categories, count: f.count, action: "warn" })
        }
        if (findings.length > 0) {
          console.warn(`guard: ${findings.length} скилл(ов) с подозрительным содержимым: ${findings.map((f) => f.skill).join(", ")} — детали в аудите`)
        }
      }
    } catch {
      // never crash plugin load
    }
  }

  // --- user prompts ---
  if (cfg.scanPrompts) {
    trackHook(
      ctx.session.hook("prompt", (event) => {
        const mutate = cfg.mode === "enforce"
        const action: AuditEvent["action"] = mutate ? "redacted" : "warn"

        // attachment path policy: a blocked file must not enter the context
        const files = event.prompt.files ?? []
        for (let i = files.length - 1; i >= 0; i--) {
          const p = uriToPath(files[i].uri)
          if (p && isPathBlocked(p, cfg)) {
            if (mutate) files.splice(i, 1)
            audit(cfg, { ts: now(), kind: "prompt", sessionID: event.sessionID, categories: ["path"], count: 1, action })
          }
        }

        const text = event.prompt.text
        if (!text) return
        const r = redact(text, patterns, scanOpts)
        // GUARD-9: keep the raw values so the wire layer can scrub copies that
        // bypassed this mutation (see the registry comment above)
        rememberValues(event.sessionID, r.matches)
        if (r.matches.length === 0) return
        if (mutate) {
          event.prompt.text = r.text
          // fix mention offsets (files/agents/skills) invalidated by the rewrite
          const delta = (pos: number) =>
            r.matches.filter((m) => m.start < pos).reduce((d, m) => d + (m.mask.length - (m.end - m.start)), 0)
          const mentioned = [
            ...(event.prompt.files ?? []),
            ...((event.prompt as { agents?: { mention?: { start: number; end: number; text: string } | undefined }[] }).agents ?? []),
            ...((event.prompt as { skills?: { mention?: { start: number; end: number; text: string } | undefined }[] }).skills ?? []),
          ]
          for (const item of mentioned) {
            const m = item.mention
            if (!m) continue
            if (r.matches.some((x) => x.start < m.end && x.end > m.start)) {
              item.mention = undefined
            } else {
              item.mention = { ...m, start: m.start + delta(m.start), end: m.end + delta(m.end) }
            }
          }
        }
        audit(cfg, { ts: now(), kind: "prompt", sessionID: event.sessionID, categories: categoriesOf(r.matches), count: r.matches.length, action })
      }),
    )
  }

  // --- tool calls ---
  trackHook(
    ctx.tool.hook("execute.before", (event) => {
      const tool = event.tool
      const input = event.input
      const mutate = cfg.mode === "enforce"
      const action: AuditEvent["action"] = mutate ? "blocked" : "warn"

      // path policy (per path: isPathBlocked is exemption-aware)
      const paths = pathStrings(input)
      if (tool === "patch" && isRecord(input) && typeof input.patchText === "string") {
        paths.push(...patchPaths(input.patchText))
      }
      for (const p of paths) {
        if (isPathBlocked(p, cfg)) {
          audit(cfg, { ts: now(), kind: "tool.before", tool, sessionID: event.sessionID, categories: ["path"], count: 1, action })
          if (mutate) veto(`guard: доступ к '${p}' заблокирован — путь в списке запрещённых (секреты/ПДн). Попроси пользователя явно одобрить работу с этим файлом.`)
          return
        }
        if (WRITE_TOOLS.has(tool) && isPathWriteProtected(p, cfg)) {
          audit(cfg, { ts: now(), kind: "tool.before", tool, sessionID: event.sessionID, categories: ["path"], count: 1, action })
          if (mutate) veto(`guard: запись в '${p}' заблокирована — путь защищён от изменений.`)
          return
        }
      }

      if (SHELL_TOOLS.has(tool) && isRecord(input) && typeof input.command === "string") {
        const blockedPath = checkCommandPaths(input.command, cfg)
        if (blockedPath) {
          audit(cfg, { ts: now(), kind: "tool.before", tool, sessionID: event.sessionID, categories: ["path"], count: 1, action })
          if (mutate) veto(`guard: команда обращается к '${blockedPath}' — доступ запрещён.`)
          return
        }
        if (cfg.depsCheck) {
          const verdict = checkInstall(input.command, cfg.blockedPackages, cfg.allowedPackages)
          if (verdict) {
            const cat = verdict.reason === "blocklist" ? "malicious-package" : "typosquat"
            depsAuditRecent.set(input.command, Date.now())
            if (depsAuditRecent.size > 100) depsAuditRecent.clear()
            audit(cfg, { ts: now(), kind: "deps", tool, sessionID: event.sessionID, categories: [cat], count: 1, action })
            if (mutate) {
              const why =
                verdict.reason === "blocklist"
                  ? "пакет в списке известных вредоносных (инциденты цепочки поставок)"
                  : `имя похоже на '${verdict.target}' (typosquat)`
              veto(`guard: установка '${verdict.name}' заблокирована — ${why}. Если установка легитимна — попроси пользователя выполнить её вручную.`)
            }
            return
          }
        }
        // agent shell commands never reach shell.create.before — schedule the post-audit here,
        // using the server location as the project dir (an explicit --prefix overrides it)
        if (cfg.postAudit && isNpmInstall(input.command)) {
          schedulePostAudit(input.command, auditDirFor(input.command, ctx.location.directory), cfg)
        }
      }

      // secret redaction on mutating input (only when every involved path is exempt)
      if (cfg.redactOnWrite) {
        const allExempt = paths.length > 0 && paths.every((p) => isPathExempt(p, cfg))
        if (!allExempt) {
          const count = deepRedact(input, patterns, mutate, undefined, scanOpts)
          if (count > 0) {
            audit(cfg, { ts: now(), kind: "tool.before", tool, sessionID: event.sessionID, categories: ["secret"], count, action: mutate ? "redacted" : "warn" })
          }
        }
      }
    }),
  )

  // --- tool results (secrets must not flow into context/logs) ---
  trackHook(
    ctx.tool.hook("execute.after", (event) => {
      const mutate = cfg.mode === "enforce"

      if (event.status === "error") {
        // bash providers often echo the failing command/stderr into the message
        const msg = event.error?.message
        if (typeof msg === "string") {
          const r = redact(msg, patterns, scanOpts)
          if (r.matches.length > 0) {
            rememberValues(event.sessionID, r.matches)
            if (mutate) event.error = new ToolError({ message: r.text })
            audit(cfg, { ts: now(), kind: "tool.after", tool: event.tool, sessionID: event.sessionID, categories: categoriesOf(r.matches), count: r.matches.length, action: mutate ? "redacted" : "warn" })
          }
        }
        return
      }

      const result = event.result as { content?: unknown; output?: unknown; metadata?: unknown }
      const cats = new Set<string>()
      let n = 0

      const scrubText = (s: string): string => {
        const r = redact(s, patterns, scanOpts)
        if (r.matches.length > 0) {
          rememberValues(event.sessionID, r.matches)
          n += r.matches.length
          for (const m of r.matches) cats.add(m.category)
          return mutate ? r.text : s
        }
        return s
      }

      const content = result.content
      if (typeof content === "string") {
        result.content = scrubText(content)
      } else if (Array.isArray(content)) {
        for (const part of content) {
          if (isRecord(part) && part.type === "text" && typeof part.text === "string") {
            part.text = scrubText(part.text)
          }
        }
      }

      // content was already scrubbed above — scan the remainder (output/metadata)
      // so matches are counted once
      const rest = { ...result, content: undefined }
      n += deepRedact(rest, patterns, mutate, undefined, scanOpts)
      if (n > 0) {
        audit(cfg, { ts: now(), kind: "tool.after", tool: event.tool, sessionID: event.sessionID, categories: [...cats].sort(), count: n, action: mutate ? "redacted" : "warn" })
      }
    }),
  )

  // --- shell backstop: every shell creation, including background shells ---
  trackHook(
    ctx.shell.hook("create.before", (event) => {
      const mutate = cfg.mode === "enforce"
      const blockedPath = checkCommandPaths(event.command, cfg)
      if (blockedPath) {
        // no throw here: shell hooks cannot veto, only tool.execute.before can.
        // neutralize the command instead, then audit the guaranteed block.
        if (mutate) {
          const safe = blockedPath.replace(/["'`<>|&]/g, "")
          event.command = `echo "guard: blocked access to '${safe}'" && exit 1`
        }
        audit(cfg, { ts: now(), kind: "shell", categories: ["path"], count: 1, action: mutate ? "blocked" : "warn" })
        return
      }
      if (cfg.depsCheck) {
        const verdict = checkInstall(event.command, cfg.blockedPackages, cfg.allowedPackages)
        if (verdict) {
          const cat = verdict.reason === "blocklist" ? "malicious-package" : "typosquat"
          if (mutate) {
            const safe = verdict.name.replace(/["'`<>|&]/g, "")
            event.command = `echo "guard: install blocked '${safe}'" && exit 1`
          }
          const last = depsAuditRecent.get(event.command)
          if (!last || Date.now() - last > DEPS_AUDIT_TTL_MS) {
            audit(cfg, { ts: now(), kind: "deps", categories: [cat], count: 1, action: mutate ? "blocked" : "warn" })
          }
          // warn mode lets the install through — it still qualifies for post-audit
          if (!mutate && cfg.postAudit) schedulePostAudit(event.command, auditDirFor(event.command, event.cwd), cfg)
          return
        }
      }
      if (cfg.postAudit) schedulePostAudit(event.command, auditDirFor(event.command, event.cwd), cfg)
      if (!cfg.redactOnWrite) return
      const r = redact(event.command, patterns, scanOpts)
      if (r.matches.length > 0) {
        // ShellCreateBefore carries no sessionID (shell can be created outside
        // a session) — remember only when one is present
        rememberValues((event as { sessionID?: string }).sessionID, r.matches)
        if (mutate) event.command = r.text
        audit(cfg, { ts: now(), kind: "shell", categories: categoriesOf(r.matches), count: r.matches.length, action: mutate ? "redacted" : "warn" })
      }
      for (const [k, v] of Object.entries(event.env)) {
        if (typeof v !== "string") continue
        const er = redactEnvValue(k, v, patterns, scanOpts)
        if (er.action === "skip") continue
        if (mutate) event.env[k] = er.value
        audit(cfg, { ts: now(), kind: "shell", categories: categoriesOf(er.matches), count: er.matches.length, action: mutate ? "redacted" : "warn" })
      }
    }),
  )

  // --- outbound context scrub (defense in depth) ---
  if (cfg.scanOutbound) {
    trackHook(
      ctx.session.hook("context", (event) => {
        const mutate = cfg.mode === "enforce"
        const sid = (event as { sessionID?: string }).sessionID
        let n = 0
        const cats = new Set<string>()
        // values masked earlier in this session (prompt/tool/wire) are
        // scrubbed literally here too: DB-restored messages can carry bare
        // occurrences that patterns cannot see
        const forms = wireValueForms(rememberedFor(sid))
        const scrub = (s: string): string => {
          let out = s
          const r = redact(out, patterns, scanOpts)
          if (r.matches.length > 0) {
            rememberValues(sid, r.matches)
            n += r.matches.length
            for (const m of r.matches) cats.add(m.category)
            out = mutate ? r.text : s
          }
          if (forms.length > 0) {
            const v = scrubRemembered(out, forms, mutate, cats)
            n += v.n
            return mutate ? v.text : out
          }
          return out
        }
        const system = event.system as Array<{ type: string; text?: string; metadata?: { experimental?: { instructions?: { key: string; text: string }[] } } }>
        for (const part of system) {
          if (typeof part.text === "string") part.text = scrub(part.text)
          // raw instruction texts live in metadata too (runtime does not
          // re-derive them from the edited text) — scrub the copies as well
          const instructions = part.metadata?.experimental?.instructions
          if (Array.isArray(instructions)) {
            for (const ins of instructions) {
              if (ins && typeof ins.text === "string") ins.text = scrub(ins.text)
            }
          }
        }
        for (const msg of event.messages) {
          const m = msg as { content?: unknown }
          if (typeof m.content === "string") {
            m.content = scrub(m.content)
          } else if (Array.isArray(m.content)) {
            for (const p of m.content) {
              // any part carrying text: "text", "reasoning" (thinking replayed
              // to the provider), tool parts with summaries, etc.
              if (isRecord(p) && typeof p.text === "string") {
                p.text = scrub(p.text)
              }
            }
          }
        }
        if (n > 0) audit(cfg, { ts: now(), kind: "context", categories: [...cats].sort(), count: n, action: mutate ? "redacted" : "warn" })
      }),
    )
  }

  // --- wire-level scrub (last resort) ---
  // GUARD-9 incident signature (2026-11-17, see docs/guard-9-investigation.md):
  // the provider received a raw credential while the prompt hook audited
  // "redacted" and the persisted message was masked — the model request was
  // built from an in-memory copy that carried the raw text, a copy neither the
  // prompt mutation nor the context scrub ever saw. The exact runtime trigger
  // could not be reproduced on v2.2.5 (direct prompt, queue-into-busy-loop and
  // resume-with-history were all tested clean with the same code and config),
  // so this hook treats the gap as structural: scrubbing the actual
  // provider request body covers every admission path and transport, whoever
  // built the copy. Audit tag for this layer: detail "wire".
  if (cfg.scanOutbound) {
    const MAX_WIRE_BYTES = 8 * 1024 * 1024
    trackHook(
      ctx.session.hook("http.request", async (event) => {
        try {
          const req = event.request
          const ct = (req.headers.get("content-type") ?? "").toLowerCase()
          if (!ct.includes("application/json")) return
          const method = req.method.toUpperCase()
          if (method !== "POST" && method !== "PUT" && method !== "PATCH") return
          // read a clone: the original request body must stay usable when we
          // decide not to rewrite (warn mode / no matches)
          const text = await req.clone().text()
          if (!text) return
          if (Buffer.byteLength(text, "utf8") > MAX_WIRE_BYTES) {
            audit(cfg, { ts: now(), kind: "context", sessionID: event.sessionID, categories: ["wire-skipped"], count: 1, action: "warn", detail: "provider request body too large to scrub" })
            return
          }
          let parsed: unknown
          try {
            parsed = JSON.parse(text)
          } catch {
            return
          }
          const mutate = cfg.mode === "enforce"
          const cats = new Set<string>()
          // belt and braces for the 422 incident class: snapshot every
          // arguments slot, then verify each mutated one still parses —
          // guard must never be able to emit invalid provider-parsed JSON.
          // Only slots whose ORIGINAL was a JSON container are tracked:
          // plain-string arguments carry no JSON contract.
          const argSlots = mutate
            ? collectArgSlots(parsed).filter((s) => tryParseJsonContainer(s.original) !== undefined)
            : []
          const n = deepRedact(parsed, patterns, mutate, undefined, scanOpts, cats)
          // GUARD-9 second pass: patterns cannot see a bare value without its
          // `key=` context, nor a body serialized from a copy taken before the
          // admission-path mask. Values the guard masked anywhere in this
          // session are replaced literally (see the registry comment).
          const vn = deepScrubValues(parsed, wireValueForms(rememberedFor(event.sessionID)), mutate, cats)
          if (n + vn === 0 || !mutate) return
          let reverted = 0
          for (const slot of argSlots) {
            const cur = slot.parent.arguments
            if (typeof cur !== "string" || cur === slot.original) continue
            try {
              JSON.parse(cur)
            } catch {
              slot.parent.arguments = slot.original
              reverted++
            }
          }
          if (reverted > 0) {
            // visibility: a revert means redaction was skipped for that field
            // (the raw text may reach the provider) — audit it loudly
            audit(cfg, { ts: now(), kind: "context", sessionID: event.sessionID, categories: ["wire-args-reverted"], count: reverted, action: "warn", detail: "wire" })
          }
          const newText = JSON.stringify(parsed)
          const headers = new Headers(req.headers)
          headers.set("content-length", String(Buffer.byteLength(newText, "utf8")))
          event.request = new Request(req.url, { method: req.method, headers, body: newText })
          audit(cfg, { ts: now(), kind: "context", sessionID: event.sessionID, categories: [...cats].sort(), count: n + vn, action: "redacted", detail: "wire" })
        } catch {
          // never break the provider request
        }
      }),
    )
  }

  return async () => {
    for (const r of tracked.splice(0)) await r.dispose()
  }
}
