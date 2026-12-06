import fs from "node:fs"
import os from "node:os"
import path from "node:path"

export type Mode = "all" | "secrets" | "sast"
export type Severity = "low" | "medium" | "high"
export type Category = "secret" | "sast"

export interface Hit {
  category: Category
  severity: Severity
  rule: string
  file: string
  line: number
  cwe?: string
}

export interface ScanResult {
  dir: string
  mode: Mode
  hits: Hit[]
  scanned: { gitleaks: number; semgrep: number }
  warnings: string[]
  /** Sanitized JSON, safe to store in evidence.db. Never contains a secret value. */
  raw: string
}

type BunProcess = {
  stdout: ReadableStream<Uint8Array>
  stderr: ReadableStream<Uint8Array>
  exited: Promise<number>
  kill(): void
}
type BunLike = {
  which(bin: string, opts?: { PATH?: string }): string | null
  spawn(cmd: string[], opts?: { cwd?: string; stdout?: "pipe"; stderr?: "pipe" }): BunProcess
}
const bun = (globalThis as unknown as { Bun: BunLike }).Bun

const TIMEOUT_MS = 180_000
const INSTALL: Record<"gitleaks" | "semgrep", string> = {
  gitleaks: "brew install gitleaks (or go install github.com/gitleaks/gitleaks/v8@latest)",
  semgrep: "brew install semgrep (or pipx install semgrep / uv tool install semgrep)",
}

const severityRank: Record<Severity, number> = { high: 3, medium: 2, low: 1 }

export const describe = (hit: Hit) =>
  hit.category === "secret"
    ? `${hit.rule} in ${hit.file}:${hit.line}`
    : `${hit.rule} at ${hit.file}:${hit.line}`

export function dedupe(hits: readonly Hit[]): Hit[] {
  const seen = new Map<string, Hit>()
  for (const hit of hits) seen.set(`${hit.category}|${hit.file}|${hit.line}|${hit.rule}`, hit)
  return [...seen.values()].sort(
    (a, b) =>
      severityRank[b.severity] - severityRank[a.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.rule.localeCompare(b.rule),
  )
}

function text(value: unknown): string {
  return typeof value === "string" ? value : ""
}

function line(value: unknown): number {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0
}

/** gitleaks v8 JSON array; a few older shapes are tolerated so a version bump does not zero the report. */
export function parseGitleaks(input: string): Hit[] {
  if (!input.trim()) return []
  const data: unknown = JSON.parse(input)
  const rows = Array.isArray(data)
    ? data
    : Array.isArray((data as { findings?: unknown })?.findings)
      ? (data as { findings: unknown[] }).findings
      : []
  return rows.flatMap((row): Hit[] => {
    if (!row || typeof row !== "object") return []
    const r = row as Record<string, unknown>
    const rule = text(r.RuleID ?? r.rule ?? r.Description)
    const file = text(r.File ?? r.file)
    if (!rule || !file) return []
    return [{ category: "secret", severity: "high", rule, file, line: line(r.StartLine ?? r.line) }]
  })
}

function semgrepSeverity(value: unknown): Severity {
  switch (String(value ?? "").toUpperCase()) {
    case "ERROR":
    case "CRITICAL":
      return "high"
    case "INFO":
      return "low"
    case "WARNING":
    case "MEDIUM":
      return "medium"
    default:
      return "medium"
  }
}

function firstCwe(metadata: unknown): string | undefined {
  const cwe = (metadata as { cwe?: unknown } | undefined)?.cwe
  if (typeof cwe === "string" && cwe) return cwe
  if (Array.isArray(cwe)) {
    const found = cwe.find((item) => typeof item === "string" && item)
    if (typeof found === "string") return found
  }
  return undefined
}

export function parseSemgrep(input: string): { hits: Hit[]; warnings: string[] } {
  const data = JSON.parse(input) as {
    results?: unknown
    errors?: unknown
  }
  const hits = (Array.isArray(data.results) ? data.results : []).flatMap((row): Hit[] => {
    if (!row || typeof row !== "object") return []
    const r = row as Record<string, unknown>
    const rule = text(r.check_id)
    const file = text(r.path)
    if (!rule || !file) return []
    const extra = r.extra as { severity?: unknown; metadata?: unknown } | undefined
    const cwe = firstCwe(extra?.metadata)
    return [
      {
        category: "sast",
        severity: semgrepSeverity(extra?.severity),
        rule,
        file,
        line: line((r.start as { line?: unknown } | undefined)?.line),
        ...(cwe === undefined ? {} : { cwe }),
      },
    ]
  })
  const warnings = (Array.isArray(data.errors) ? data.errors : [])
    .map((error) =>
      typeof error === "string"
        ? error
        : text((error as { message?: unknown; type?: unknown })?.message) ||
          text((error as { type?: unknown })?.type),
    )
    .filter(Boolean)
    .slice(0, 3)
    .map((warning) => `semgrep: ${warning.slice(0, 200)}`)
  return { hits, warnings }
}

async function run(cmd: string, args: string[], cwd: string): Promise<{ code: number; stdout: string; stderr: string }> {
  const proc = bun.spawn([cmd, ...args], { cwd, stdout: "pipe", stderr: "pipe" })
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => {
      proc.kill()
      resolve("timeout")
    }, TIMEOUT_MS)
  })
  try {
    const [stdout, stderr, code] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      Promise.race([proc.exited, timeout]),
    ])
    if (code === "timeout") throw new Error(`${path.basename(cmd)} timed out after ${TIMEOUT_MS / 1000}s`)
    return { code, stdout, stderr }
  } finally {
    if (timer) clearTimeout(timer)
  }
}

const tail = (value: string) => value.trim().slice(-800)

function which(bin: string) {
  return bun.which(bin, { PATH: process.env.PATH ?? "" })
}

function normalize(hit: Hit, dir: string): Hit {
  const absolute = path.resolve(dir, hit.file)
  return { ...hit, file: path.relative(dir, absolute) || path.basename(absolute) }
}

export async function scan(input: { dir: string; mode?: Mode; config?: string }): Promise<ScanResult> {
  const dir = path.resolve(input.dir)
  let info: fs.Stats
  try {
    info = fs.statSync(dir)
  } catch {
    throw new Error(`Directory not found: ${dir}`)
  }
  if (!info.isDirectory()) throw new Error(`Not a directory: ${dir}`)

  const mode = input.mode ?? "all"
  const needed: Array<"gitleaks" | "semgrep"> =
    mode === "all" ? ["gitleaks", "semgrep"] : [mode === "secrets" ? "gitleaks" : "semgrep"]
  const resolved: Record<"gitleaks" | "semgrep", string | null> = {
    gitleaks: null,
    semgrep: null,
  }
  for (const bin of needed) resolved[bin] = which(bin)
  const missing = needed.filter((bin) => !resolved[bin])
  if (missing.length)
    throw new Error(
      `${missing.join(" and ")} not found in PATH. Install: ${missing
        .map((bin) => `${bin} -> ${INSTALL[bin]}`)
        .join("; ")}. Then retry whitebox_scan.`,
    )

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "qwm-whitebox-secrets-"))
  try {
    let gitleaksHits: Hit[] = []
    let semgrepHits: Hit[] = []
    let warnings: string[] = []

    if (mode !== "sast") {
      const report = path.join(tmp, "gitleaks.json")
      // --redact keeps the temp report free of token values as well.
      const result = await run(
        resolved.gitleaks!,
        ["detect", "--source", dir, "--no-git", "--redact", "--report-format", "json", "--report-path", report],
        dir,
      )
      // Exit 1 means leaks were found; anything higher is a usage or scan error.
      if (result.code > 1) throw new Error(`gitleaks failed (exit ${result.code}): ${tail(result.stderr)}`)
      if (fs.existsSync(report)) {
        try {
          gitleaksHits = parseGitleaks(fs.readFileSync(report, "utf8"))
        } catch {
          throw new Error(`gitleaks returned an unreadable JSON report: ${tail(result.stderr)}`)
        }
      } else if (result.code !== 0) {
        throw new Error(`gitleaks found leaks but wrote no JSON report (exit ${result.code}): ${tail(result.stderr)}`)
      }
    }

    if (mode !== "secrets") {
      const result = await run(
        resolved.semgrep!,
        ["scan", "--json", "--quiet", "--metrics", "off", "--config", input.config || "auto", dir],
        dir,
      )
      let parsed: { hits: Hit[]; warnings: string[] } | undefined
      try {
        parsed = parseSemgrep(result.stdout)
      } catch {
        throw new Error(
          `semgrep returned unreadable JSON (exit ${result.code}): ${tail(result.stderr) || tail(result.stdout)}`,
        )
      }
      semgrepHits = parsed.hits
      warnings = warnings.concat(parsed.warnings)
      if (result.code !== 0) {
        if (semgrepHits.length === 0) throw new Error(`semgrep failed (exit ${result.code}): ${tail(result.stderr)}`)
        warnings.push(`semgrep exited ${result.code}, results may be partial: ${tail(result.stderr)}`)
      }
    }

    const scanned = { gitleaks: gitleaksHits.length, semgrep: semgrepHits.length }
    const hits = dedupe([...gitleaksHits, ...semgrepHits].map((hit) => normalize(hit, dir)))
    const raw = JSON.stringify(
      { tool: "whitebox_scan", dir, mode, scanned, warnings, findings: hits.map((hit) => ({ ...hit, description: describe(hit) })) },
      null,
      2,
    )
    return { dir, mode, hits, scanned, warnings, raw }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}
