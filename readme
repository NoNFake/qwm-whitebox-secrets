qwm-whitebox-secrets
------------------------

A whitebox scan tool for OpenCode and FuckCode.

`whitebox_scan` runs gitleaks and semgrep on a local directory, records
the findings in `~/.fuckcode/pentest-evidence/evidence.db`, and returns a
short file:line list. `/findings` and `report_gen` see the results at once,
so the agent reads three flagged lines instead of grepping two hundred files.

Secret values are never written to the database or the evidence log:
gitleaks runs with `--redact`, and the plugin stores only rule, file and line.


Requirements
------------------------

OpenCode v2+ or FuckCode v2+, plus both scanners:

macOS:
brew install gitleaks semgrep

Linux:
go install github.com/gitleaks/gitleaks/v8@latest
pipx install semgrep        # or: uv tool install semgrep

A missing scanner is reported by the tool with the install command.
`semgrep --config auto` downloads the registry rules on first use; pass
`config` to run offline or with your own ruleset.


Install
------------------------

Linux and macOS:
curl -fsSL https://raw.githubusercontent.com/NoNFake/qwm-whitebox-secrets/main/install.sh | bash


Install from a clone:
git clone https://github.com/NoNFake/qwm-whitebox-secrets.git
cd qwm-whitebox-secrets
./install.sh


The installer detects `opencode` and `fuckcode` on PATH and installs the
plugin for each one it finds:

~/.config/opencode/plugins/qwm-whitebox-secrets/
~/.config/fuckcode/plugins/qwm-whitebox-secrets/

An existing copy is moved to `<dir>.bak.<date>` before it is replaced,
so re-run the same command to update. Restart opencode / fuckcode after
installing.

No npm install is needed: the host provides `effect` and `@opencode/plugin`.


Usage
------------------------

Ask for a review of a local repository:

Check this repository for hardcoded secrets and vulnerabilities.

The agent calls `whitebox_scan({})` and gets back:

whitebox_scan /home/me/app (mode=all)
gitleaks: 1, semgrep: 1 -> 2 findings, 2 new, 0 duplicates
evidence: 6e8b8040820fd8ed3e72eec22db86de3a057c1b88124563aee9b53570c4cfaf1

high   secret app.ts:3                     test-key
high   sast   app.ts:9                     xss

Open just these lines and confirm exploitability; test keys and fixtures are false positives.


Parameters:

dir      string   directory to scan, absolute or relative to the session
                  directory (default: session directory)
mode     string   all | secrets | sast (default: all)
config   string   semgrep config: auto, p/owasp-top-ten, or a local path
                  (default: auto)


How it works
------------------------

gitleaks detect --source <dir> --no-git --redact --report-format json
semgrep scan --json --quiet --metrics off --config <config> <dir>

Results are deduplicated and written as one `audit_log` row plus
`findings` rows, with the repo root in `data` so the same relative path
in another checkout is a separate finding. A rescan of the same directory
reports duplicates instead of adding them again. At most 50 hits are
shown to the model; everything is in the database and in the evidence log
(`read_evidence("<id>")`).

Semgrep severity maps ERROR -> high, WARNING -> medium, INFO -> low.
Every gitleaks hit is high. Scans time out after 180 seconds.


Tests
------------------------

bun test

The tests use fake `gitleaks`/`semgrep` scripts, a temporary evidence
database, and assert that a secret never reaches the log, the DB or the
tool output.


Uninstall
------------------------

rm -rf ~/.config/opencode/plugins/qwm-whitebox-secrets
rm -rf ~/.config/fuckcode/plugins/qwm-whitebox-secrets
