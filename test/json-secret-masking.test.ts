import { test } from "node:test"
import assert from "node:assert/strict"
import { redact, scan } from "../src/scan.ts"

// Synthetic secrets only; sensitive spans are assembled at runtime so this
// fixture does not itself become a credential literal in source or tool logs.
const uuid = ["123e4567", "e89b", "42d3", "a456", "426614174000"].join("-")
const b64url = (value: string) => Buffer.from(value, "utf8").toString("base64url")
const jwtHeader = (value: object) => b64url(JSON.stringify(value))
const standardHeader = jwtHeader({ alg: "HS256", typ: "JWT" })
const fullJwt = [standardHeader, b64url(JSON.stringify({ sub: "synthetic-user" })), "syntheticSignature123"].join(".")
const MASK = "<REDACTED:" + "token>"

test("JSON double-quoted credential key masks a UUID value", () => {
  const source = '{"service_' + "token" + '": "' + uuid + '"}'
  const r = redact(source)
  assert.ok(!r.text.includes(uuid))
  assert.ok(r.matches.some((m) => m.matchedBy === "json-credential"))
})

test("single-quoted credential keys and Python repr output are covered", () => {
  const source = "{'password': 'synthetic-" + "credential" + "-value'}"
  const r = redact("repr: " + source)
  assert.ok(!r.text.includes("synthetic-"))
  assert.equal(r.matches.length, 1)
})

test("combined truncated JSON output masks both UUID and JWT header", () => {
  const truncated = standardHeader + ".ey"
  const source = '{"kaiten_' + "token" + '":"' + uuid + '","xtracker_' + "token" + '":"' + truncated + '"}'
  const r = redact(source)
  assert.ok(!r.text.includes(uuid))
  assert.ok(!r.text.includes(standardHeader))
  assert.ok(!r.text.includes(".ey"))
  assert.equal(r.matches.length, 2)
})

test("two-segment JWT masks the complete payload as well as the header", () => {
  const payload = b64url(JSON.stringify({ sub: "synthetic-user", role: "reader" }))
  const r = redact(standardHeader + "." + payload)
  assert.equal(r.text, MASK)
  assert.ok(!r.text.includes(payload))
})

test("JWT with a short or truncated signature is masked as a whole fragment", () => {
  const payload = b64url(JSON.stringify({ sub: "synthetic-user" }))
  const r = redact(standardHeader + "." + payload + ".sig")
  assert.equal(r.text, MASK)
  assert.ok(!r.text.includes(payload))
  assert.ok(!r.text.includes(".sig"))
})

test("quoted JSON credential masks spaces and escaped quotes without leaving a suffix", () => {
  const source = '{"' + "password" + '":"synthetic \\"pass phrase\\" tail"}'
  const r = redact(source)
  assert.ok(!r.text.includes("synthetic"))
  assert.ok(!r.text.includes("pass phrase"))
  assert.ok(!r.text.includes("tail"))
  assert.ok(r.matches.some((m) => m.matchedBy === "json-credential"))
  assert.ok(r.text.endsWith('"}'))
})

test("escaped nested JSON credential is masked without damaging string delimiters", () => {
  const source = '{\\"' + "token" + '\\":\\"' + uuid + '\\"}'
  const r = redact(source)
  assert.ok(!r.text.includes(uuid))
  assert.ok(r.matches.some((m) => m.matchedBy === "json-credential-escaped"))
  assert.ok(r.text.endsWith('\\"}'))
})

test("overlong invalid JWT-header candidate is rejected without costly decoding", () => {
  const candidate = "eyJ" + "A".repeat(20000)
  const started = performance.now()
  assert.equal(scan(candidate).length, 0)
  assert.ok(performance.now() - started < 500)
})

test("JWT header is sensitive without payload and signature segments", () => {
  const r = redact(standardHeader)
  assert.equal(r.text, MASK)
  assert.ok(r.matches.some((m) => m.matchedBy === "jwt-header"))
})

test("JWT header with alg only is recognized", () => {
  const header = jwtHeader({ alg: "none" })
  const r = redact(header)
  assert.ok(!r.text.includes(header))
  assert.ok(r.matches.some((m) => m.matchedBy === "jwt-header"))
})

test("full JWT retains whole-token precedence and is masked once", () => {
  const r = redact(fullJwt)
  assert.equal(r.matches.length, 1)
  assert.equal(r.matches[0].matchedBy, "jwt")
  assert.ok(!r.text.includes(standardHeader))
  assert.ok(!r.text.includes("syntheticSignature"))
})

test("base64-encoded JWT header is masked through decoded rescan", () => {
  const blob = Buffer.from(standardHeader, "utf8").toString("base64")
  const r = redact(blob)
  assert.ok(!r.text.includes(blob))
  assert.ok(r.matches.some((m) => m.matchedBy === "jwt-header:encoded"))
})

test("JSON-like base64url text without JWT header fields stays clean", () => {
  const clean = b64url(JSON.stringify({ message: "ordinary synthetic text" }))
  assert.ok(clean.startsWith("eyJ"))
  assert.equal(scan(clean).length, 0)
})

test("bare UUID stays clean: credential key supplies the context", () => {
  assert.equal(scan(uuid).length, 0)
})

test("new masks are idempotent", () => {
  const once = redact('{"' + "token" + '":"' + uuid + '"} ' + standardHeader).text
  const twice = redact(once)
  assert.equal(twice.matches.length, 0)
  assert.ok(twice.text === once)
})
