import { Database } from "bun:sqlite"
import { describe, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { evidenceDir, store } from "../src/evidence"
import { dedupe, parseGitleaks, parseSemgrep, scan } from "../src/scan"

const SECRET = "sk_live_ABCDEF1234567890"

const gitleaksJson = JSON.stringify([
  { RuleID: "generic-api-key", File: "app/config.ts", StartLine: 12, Secret: SECRET },
  { rule: "aws-access-token", file: "infra/main.tf", line: 3 },
])

const semgrepJson = JSON.stringify({
  results: [
    {
      check_id: "typescript.express.audit",
      path: "src/app.ts",
      start: { line: 7 },
      extra: { severity: "ERROR", metadata: { cwe: ["CWE-79: Improper Neutralization"] } },
    },
    {
      check_id: "typescript.audit.info",
      path: "src/util.ts",
      start: { line: 3 },
      extra: { severity: "INFO", metadata: {} },
    },
  ],
  errors: [{ message: "skipped a minified file" }],
})

const oldPath = process.env.PATH
const oldHome = process.env.OPENCODE_TEST_HOME

describe("parsers", () => {
  test("gitleaks v8 and legacy keys", () => {
    const hits = parseGitleaks(gitleaksJson)
    expect(hits).toHaveLength(2)
    expect(hits[0]).toMatchObject({ category: "secret", severity: "high", rule: "generic-api-key", file: "app/config.ts", line: 12 })
    expect(hits[1]).toMatchObject({ rule: "aws-access-token", file: "infra/main.tf", line: 3 })
    expect(JSON.stringify(hits)).not.toContain(SECRET)
  })

  test("semgrep severity, cwe and warnings", () => {
    const { hits, warnings } = parseSemgrep(semgrepJson)
    expect(hits).toHaveLength(2)
    expect(hits[0]).toMatchObject({ category: "sast", severity: "high", line: 7, cwe: "CWE-79: Improper Neutralization" })
    expect(hits[1]).toMatchObject({ severity: "low" })
    expect("cwe" in hits[1]).toBe(false)
    expect(warnings).toEqual(["semgrep: skipped a minified file"])
  })

  test("dedupe keeps one hit and sorts by severity", () => {
    const hits = dedupe([
      { category: "sast", severity: "low", rule: "b", file: "b.ts", line: 2 },
      { category: "secret", severity: "high", rule: "a", file: "a.ts", line: 1 },
      { category: "secret", severity: "high", rule: "a", file: "a.ts", line: 1 },
    ])
    expect(hits.map((hit) => hit.rule)).toEqual(["a", "b"])
  })
})

describe("scan", () => {
  test("misses are reported with an install hint", async () => {
    const bin = fs.mkdtempSync(path.join(os.tmpdir(), "hitebox-empty-"))
    process.env.PATH = bin
    await expect(scan({ dir: bin, mode: "secrets" })).rejects.toThrow(/gitleaks not found.*brew install gitleaks/)
    process.env.PATH = oldPath
    fs.rmSync(bin, { recursive: true, force: true })
  })

  test("end to end: both scanners, evidence.db, no secret leaves the process", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hitebox-test-"))
    const repo = path.join(tmp, "repo")
    const bin = path.join(tmp, "bin")
    fs.mkdirSync(path.join(repo, "src"), { recursive: true })
    fs.mkdirSync(bin)
    fs.writeFileSync(path.join(repo, "src/app.ts"), "const x = 1\n")

    fs.writeFileSync(
      path.join(bin, "gitleaks"),
      `#!/usr/bin/env bash
out=""
prev=""
for arg in "$@"; do
  [ "$prev" = "--report-path" ] && out="$arg"
  prev="$arg"
done
cat > "$out" <<'JSON'
${gitleaksJson}
JSON
exit 1
`,
      { mode: 0o755 },
    )
    fs.writeFileSync(
      path.join(bin, "semgrep"),
      `#!/usr/bin/env bash
cat <<'JSON'
${semgrepJson}
JSON
`,
      { mode: 0o755 },
    )

    process.env.PATH = `${bin}:${oldPath}`
    process.env.OPENCODE_TEST_HOME = tmp

    try {
      const result = await scan({ dir: repo, mode: "all" })
      expect(result.hits).toHaveLength(4)
      expect(result.scanned).toEqual({ gitleaks: 2, semgrep: 2 })
      expect(result.warnings).toHaveLength(1)

      const saved = store({
        toolName: "whitebox_scan",
        command: "whitebox_scan test",
        summary: "4 findings",
        raw: result.raw,
        dir: repo,
        hits: result.hits,
      })
      expect(saved.inserted).toBe(4)

      const again = store({
        toolName: "whitebox_scan",
        command: "whitebox_scan test",
        summary: "4 findings",
        raw: result.raw,
        dir: repo,
        hits: result.hits,
      })
      expect(again.inserted).toBe(0)
      expect(again.duplicates).toBe(4)

      const db = new Database(path.join(evidenceDir(), "evidence.db"), { readonly: true })
      const rows = db.query("SELECT description, data FROM findings").all() as Array<{ description: string; data: string }>
      expect(rows).toHaveLength(4)
      expect(rows.every((row) => !row.description.includes(SECRET) && !row.data.includes(SECRET))).toBe(true)
      db.close()

      const logs = fs.readdirSync(evidenceDir()).filter((file) => file.endsWith(".log"))
      expect(logs).toHaveLength(2)
      for (const log of logs)
        expect(fs.readFileSync(path.join(evidenceDir(), log), "utf8")).not.toContain(SECRET)
      expect(result.raw).not.toContain(SECRET)
    } finally {
      process.env.PATH = oldPath
      process.env.OPENCODE_TEST_HOME = oldHome
      fs.rmSync(tmp, { recursive: true, force: true })
    }
  })
})
