import { Database } from "bun:sqlite"
import crypto from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { describe, type Hit } from "./scan"

// Same default as the built-in pentest tools; OPENCODE_TEST_HOME keeps tests out of the real DB.
export const evidenceDir = () =>
  path.join(process.env.OPENCODE_TEST_HOME ?? os.homedir(), ".fuckcode", "pentest-evidence")

// The subset of the shared schema this plugin writes. The core creates the rest (FTS, state) on its next open.
const SCHEMA = `
  CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    command TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    trace_id TEXT,
    scope TEXT
  );
  CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    audit_log_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_ref TEXT,
    created_at INTEGER NOT NULL,
    host TEXT,
    port INTEGER,
    protocol TEXT,
    service TEXT,
    data TEXT,
    confidence TEXT,
    cwe TEXT,
    cvss_score REAL,
    cvss_vector TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_findings_audit_log_id ON findings (audit_log_id);
  CREATE INDEX IF NOT EXISTS idx_findings_category_severity ON findings (category, severity);
`

export interface StoreResult {
  id: string
  inserted: number
  duplicates: number
}

export function store(input: {
  toolName: string
  command: string
  summary: string
  raw: string
  dir: string
  hits: readonly Hit[]
}): StoreResult {
  const dir = evidenceDir()
  fs.mkdirSync(dir, { recursive: true })

  const id = crypto.randomBytes(32).toString("hex")
  const logPath = path.join(dir, id + ".log")
  const tmpPath = logPath + ".tmp"
  fs.writeFileSync(tmpPath, input.raw, "utf8")
  fs.renameSync(tmpPath, logPath)

  const db = new Database(path.join(dir, "evidence.db"))
  try {
    db.run("PRAGMA journal_mode = WAL")
    db.run("PRAGMA busy_timeout = 5000")
    db.run(SCHEMA)

    let inserted = 0
    let duplicates = 0
    db.transaction(() => {
      db.run(
        "INSERT INTO audit_log (id, tool_name, command, summary, raw_path, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [id, input.toolName, input.command, input.summary, logPath, Buffer.byteLength(input.raw), Date.now()],
      )
      const exists = db.query("SELECT 1 FROM findings WHERE category = ? AND description = ? AND data = ? LIMIT 1")
      const insert = db.query(
        "INSERT INTO findings (id, audit_log_id, category, severity, description, evidence_ref, created_at, data, cwe) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      for (const hit of input.hits) {
        const description = describe(hit)
        // The repo root is part of the identity: the same relative file:line in another checkout is a new finding.
        const data = JSON.stringify({ rule: hit.rule, file: hit.file, line: hit.line, dir: input.dir })
        if (exists.get(hit.category, description, data)) {
          duplicates++
          continue
        }
        insert.run(
          crypto.randomBytes(32).toString("hex"),
          id,
          hit.category,
          hit.severity,
          description,
          id,
          Date.now(),
          data,
          hit.cwe ?? null,
        )
        inserted++
      }
    })()

    return { id, inserted, duplicates }
  } finally {
    db.close()
  }
}
