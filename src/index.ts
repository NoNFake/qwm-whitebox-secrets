import { Tool } from "@opencode/plugin/effect"
import { define } from "@opencode/plugin/effect/plugin"
import { Effect, Schema } from "effect"
import path from "node:path"
import { store } from "./evidence"
import { scan, type Hit } from "./scan"

const PROMPT =
  "Before manually grepping source code for vulnerabilities or hardcoded credentials, run whitebox_scan on the target directory. It runs gitleaks and semgrep deterministically in seconds and records findings to evidence.db. Inspect only the flagged files and verify exploitability before reporting."

const DESCRIPTION =
  "Scan a local directory for hardcoded secrets (gitleaks) and code vulnerabilities (semgrep), and record the results in evidence.db for /findings and report_gen. Use this before manually grepping for credentials or audit issues. Returns a compact file:line list; verify each hit before reporting."

const Mode = Schema.Literals(["all", "secrets", "sast"])
const Severity = Schema.Literals(["low", "medium", "high"])
const Category = Schema.Literals(["secret", "sast"])

const Input = Schema.Struct({
  dir: Schema.optionalKey(Schema.String).annotate({
    description: "Directory to scan, absolute or relative to the session directory. Defaults to the session directory.",
  }),
  mode: Schema.optionalKey(Mode).annotate({
    description: 'Which scanners to run: "all" (default), "secrets" (gitleaks), or "sast" (semgrep).',
  }),
  config: Schema.optionalKey(Schema.String).annotate({
    description: 'Semgrep config, for example "auto", "p/owasp-top-ten", or a local rules path. Defaults to "auto".',
  }),
})

const Finding = Schema.Struct({
  category: Category,
  severity: Severity,
  rule: Schema.String,
  file: Schema.String,
  line: Schema.Number,
  cwe: Schema.optionalKey(Schema.String),
})

const Output = Schema.Struct({
  dir: Schema.String,
  mode: Mode,
  total: Schema.Number,
  recorded: Schema.Number,
  duplicates: Schema.Number,
  truncated: Schema.Boolean,
  evidenceRef: Schema.String,
  warnings: Schema.Array(Schema.String),
  findings: Schema.Array(Finding),
})

const MAX = 50

const error = (cause: unknown) =>
  new Tool.Error({ message: cause instanceof Error ? cause.message : String(cause) })

function render(result: {
  dir: string
  mode: string
  scanned: { gitleaks: number; semgrep: number }
  hits: readonly Hit[]
  warnings: string[]
  evidenceRef: string
  recorded: number
  duplicates: number
}) {
  const lines = [
    `whitebox_scan ${result.dir} (mode=${result.mode})`,
    `gitleaks: ${result.scanned.gitleaks}, semgrep: ${result.scanned.semgrep} -> ${result.hits.length} findings, ${result.recorded} new, ${result.duplicates} duplicates`,
    `evidence: ${result.evidenceRef} (read_evidence("${result.evidenceRef}") for the sanitized report)`,
  ]
  if (result.hits.length === 0) lines.push("", "No secrets or SAST findings.")
  else {
    lines.push("")
    for (const hit of result.hits.slice(0, MAX)) {
      lines.push(
        `${hit.severity.padEnd(6)} ${hit.category.padEnd(6)} ${`${hit.file}:${hit.line}`.padEnd(40)} ${hit.rule}`,
      )
    }
    if (result.hits.length > MAX)
      lines.push("", `(${result.hits.length - MAX} more stored; open /findings or call report_gen)`)
    lines.push("", "Open just these lines and confirm exploitability; test keys and fixtures are false positives.")
  }
  if (result.warnings.length) lines.push("", ...result.warnings.slice(0, 3).map((warning) => `warning: ${warning}`))
  return lines.join("\n")
}

export default define({
  id: "qwm-whitebox-secrets",
  effect: Effect.fn("QwmWhiteboxSecrets")(function* (ctx) {
    const root = ctx.location.directory

    yield* ctx.tool.transform((editor) =>
      editor.add({
        name: "whitebox_scan",
        description: DESCRIPTION,
        input: Input,
        output: Output,
        execute: (input) =>
          Effect.gen(function* () {
            const dir = path.resolve(root, input.dir ?? ".")
            const result = yield* Effect.tryPromise({
              try: () => scan({ dir, mode: input.mode, config: input.config }),
              catch: error,
            })
            const saved = yield* Effect.try({
              try: () =>
                store({
                  toolName: "whitebox_scan",
                  command: `whitebox_scan ${result.dir} (mode=${result.mode})`,
                  summary: `${result.hits.length} findings (gitleaks ${result.scanned.gitleaks}, semgrep ${result.scanned.semgrep}) in ${result.dir}`,
                  raw: result.raw,
                  dir: result.dir,
                  hits: result.hits,
                }),
              catch: (cause) => error(new Error(`scan finished but evidence.db write failed: ${cause}`)),
            })
            const truncated = result.hits.length > MAX
            const output = {
              dir: result.dir,
              mode: result.mode,
              total: result.hits.length,
              recorded: saved.inserted,
              duplicates: saved.duplicates,
              truncated,
              evidenceRef: saved.id,
              warnings: result.warnings,
              findings: result.hits.slice(0, MAX),
            }
            return {
              output,
              content: render({
                dir: result.dir,
                mode: result.mode,
                scanned: result.scanned,
                hits: result.hits,
                warnings: result.warnings,
                evidenceRef: saved.id,
                recorded: saved.inserted,
                duplicates: saved.duplicates,
              }),
              metadata: { findings: result.hits.length, recorded: saved.inserted },
            }
          }),
      }),
    )

    yield* ctx.session.hook("context", (event) =>
      Effect.sync(() => {
        event.system.push({ type: "text", text: PROMPT })
      }),
    )
  }),
})
