# `telltale` v8 P1 Plan — Agent Skills (`pkg/skillaudit`), MCP Apps (`pkg/appaudit`), Tasks & MRTR/Elicitation

> **Prerequisite:** [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md) and [PLAN_P0.md](PLAN_P0.md) MUST be implemented and passing their Release Gates before starting this plan.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Follow the Agent Execution Protocol in [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md). All tests MUST run 100% offline.

---

## Goal Description

Implement telltale's **P1** security checks covering the four high-impact MCP extensions rolling out into production in late 2026:

1. **Agent Skills Bundles (`SKL-01`–`SKL-03`, SEP-2640, `pkg/skillaudit`):**
   - Pure-Go stdlib-only `pkg/skillaudit` (bounded custom YAML frontmatter parser, zero third-party YAML deps) catching `SKILL.md` frontmatter privilege traps (`allowed-tools` wildcards, render-time `` !`cmd` `` shell execution, session-persistent `hooks` / `PostToolUse` `updatedMCPToolOutput`, `model:` downgrades, non-portable harness keys), the deterministic 3-bit **"Lethal Trifecta"** classifier (private data + untrusted ingestion + external egress), and malicious skill primitives (`curl|sh`, `sudo`, hidden HTML comments, large Base64 blobs, writes to `MEMORY.md`/`SOUL.md`/`CLAUDE.md`/`.git/hooks`).
   - Automatic `SKILL.md` snapshot ingestion in `telltale audit` (via `os.Root`, including `skills/**/SKILL.md` and `.claude/skills/**/SKILL.md` while keeping other `.claude/` files excluded) AND live `skills/list` + `resources/read` SHA-256 digest, byte-size, NFKC path parity, `"resources": "dynamic"`, and `../` traversal checks in `telltale probe`.
2. **MCP Apps UI Resources (`EXT-05`, SEP-1865, `pkg/appaudit`):**
   - Authorize and add `golang.org/x/net` (pure Go) to `go.mod` for `golang.org/x/net/html` tokenization.
   - Fetch every `ui://` resource via `resources/read` (content-item `_meta.ui` overrides list metadata!), audit dangerous defaults (`'unsafe-inline'` default CSP paired with DOM XSS sinks; default `visibility: ["model", "app"]` exposing destructive tools to UI iframes), lint `_meta.ui.csp` origins (reject `http://`, bare `*`, paths/queries; warn on `frameDomains` escape), flag `_meta.ui.permissions` misplaced on tools, and detect DOM XSS sinks (`innerHTML`, `eval`, `document.write`, `onerror=`) and wildcard `postMessage(..., '*')` — wired into both `telltale probe` AND static `ui://` HTML files in `telltale audit`.
3. **Tasks Extension (`EXT-01`, `EXT-02`, SEP-2663):**
   - Read-only conformance checks asserting removed `2025-11-25` methods (`tasks/list`, `tasks/result`) return `-32601`, omitted `io.modelcontextprotocol/tasks` draws `-32021`, and mismatched `Mcp-Name: <taskId>` draws `-32020`.
   - Active conformance checks (`--active-conformance`) sampling 10–30 task IDs to flag sequential counters, timestamp-prefixed IDs (UUIDv1/v7), or `< 128`-bit entropy, plus cross-principal (`--token-a`/`--token-b`) existence-oracle detection (requiring uniform `401` or `-32602`).
4. **MRTR & Elicitation (`EXT-03`, `EXT-04`, SEP-2322 / SEP-1036):**
   - Passive checks flagging retired `-32042` / `elicitationId` on `2026-07-28`+, verifying `-32021` capability gating, and linting `elicitation/create` payloads (form-mode flat primitive schema, zero credential fields, zero clickable URLs; URL-mode `https://`, no Punycode `xn--`, no pre-auth/identity query params).
   - Active MRTR checks (`--active-conformance`) inspecting `InputRequiredResult.requestState` for raw unsigned Base64 JSON and running non-destructive `action: "decline"` retries with 1-bit flipped `requestState` and cross-principal replay (`--token-a`/`--token-b`).

---

## P1 Finding Catalog (Additive Schema `1.3`)

| Finding ID | Check | Severity | Family | CWE | OWASP | Spec / RFC | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SKILL-INTEGRITY-MISMATCH` | `SKL-01` | `high` | `skill_security` | `CWE-354`, `CWE-22` | `AST02`, `MCP04` | `SEP-2640` | `MUST` | Live probe |
| `SKILL-DYNAMIC-RESOURCES` | `SKL-01` | `medium` | `skill_security` | `CWE-494` | `AST02`, `MCP04` | `SEP-2640` | `SHOULD` | Live probe |
| `SKILL-FRONTMATTER-PRIVILEGE-TRAP` | `SKL-02` | `high` | `skill_security` | `CWE-269`, `CWE-78` | `AST01`, `AST03` | `SEP-2640` | `MUST` | Static + Live |
| `SKILL-NONPORTABLE-HARNESS-KEY` | `SKL-02` | `low` | `skill_security` | `CWE-757` | `AST06` | `SEP-2640` | `SHOULD` | Static + Live |
| `SKILL-LETHAL-TRIFECTA` | `SKL-03` | `critical` | `skill_security` | `CWE-200`, `CWE-74` | `AST01`, `MCP01` | `SEP-2640` | `MUST` | Static + Live |
| `SKILL-MALICIOUS-PRIMITIVE` | `SKL-03` | `high` | `skill_security` | `CWE-78`, `CWE-506` | `AST02`, `MCP06` | `SEP-2640` | `MUST` | Static + Live |
| `APP-UNSAFE-INLINE-CSP` | `EXT-05` | `high` | `app_security` | `CWE-79`, `CWE-693` | `MCP05`, `MCP06` | `SEP-1865` | `MUST` | Static + Live |
| `APP-DESTRUCTIVE-TOOL-VISIBLE` | `EXT-05` | `high` | `app_security` | `CWE-284`, `CWE-732` | `MCP02`, `MCP07` | `SEP-1865` | `SHOULD` | Static + Live |
| `APP-CSP-ORIGIN-INVALID` | `EXT-05` | `medium` | `app_security` | `CWE-693`, `CWE-346` | `MCP07` | `SEP-1865` | `MUST` | Static + Live |
| `APP-MISPLACED-PERMISSIONS` | `EXT-05` | `medium` | `app_security` | `CWE-732` | `MCP02` | `SEP-1865` | `MUST` | Static + Live |
| `APP-DOM-XSS-OR-POSTMESSAGE` | `EXT-05` | `high` | `app_security` | `CWE-79`, `CWE-345` | `MCP05` | `SEP-1865` | `MUST` | Static + Live |
| `TASK-PROTOCOL-DRIFT` | `EXT-01` | `medium` | `extension_security` | `CWE-650`, `CWE-755` | `MCP07` | `SEP-2663` | `MUST` | Live probe |
| `TASK-ID-PREDICTABLE` | `EXT-02` | `high` | `extension_security` | `CWE-330`, `CWE-340` | `MCP07` | `SEP-2663` | `MUST` | Live (`--active-conformance`) |
| `TASK-CROSS-PRINCIPAL-ORACLE` | `EXT-02` | `high` | `extension_security` | `CWE-639`, `CWE-209` | `MCP01`, `MCP07` | `SEP-2663` | `MUST` | Live (`--active-conformance` + `--token-a/b`) |
| `ELICIT-RETIRED-OR-UNGATED` | `EXT-03` | `medium` | `extension_security` | `CWE-755`, `CWE-284` | `MCP07` | `SEP-2322` | `Deprecated` | Live probe |
| `MRTR-UNSIGNED-REQUEST-STATE` | `EXT-03` | `high` | `extension_security` | `CWE-345`, `CWE-565` | `MCP07` | `SEP-2322` | `MUST` | Live (`--active-conformance`) |
| `MRTR-TAMPERABLE-OR-REPLAYABLE` | `EXT-03` | `critical` | `extension_security` | `CWE-345`, `CWE-294` | `MCP07` | `SEP-2322` | `MUST` | Live (`--active-conformance`) |
| `ELICIT-PAYLOAD-UNSAFE` | `EXT-04` | `high` | `extension_security` | `CWE-522`, `CWE-601` | `MCP03`, `MCP07` | `SEP-1036` | `MUST` | Static + Live |

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    P0["PLAN_P0 (Completed)"]
    S1["P1-S1: pkg/skillaudit (Frontmatter, Traps & Lethal Trifecta)"]
    S2["P1-S2: SKILL.md Audit Snapshot & Live skills/list Parity"]
    S3["P1-S3: pkg/appaudit (x/net/html, CSP, Visibility) & Wiring"]
    S4["P1-S4: Tasks Extension Conformance, Entropy & Oracle Probes"]
    S5["P1-S5: MRTR RequestState Integrity & Elicitation Payload Linter"]
    S6["P1-S6: P1 Fixtures, Mock Servers, Corpus Gate & Docs Sync"]

    P0 --> S1
    S1 --> S2
    P0 --> S3
    P0 --> S4
    P0 --> S5
    S2 --> S6
    S3 --> S6
    S4 --> S6
    S5 --> S6
```

*Parallelization notes:* Slices **1**, **3**, **4**, and **5** are completely independent on top of `PLAN_P0` and can run in parallel. Slice **2** depends on Slice **1**.

---

## P1 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **P1-RISK-01** | **YAML Frontmatter DoS / Parser Bugs Without Third-Party YAML:** Deeply nested YAML, billion-laughs aliases (`&a`), multi-line folded scalars, or CRLF line endings could trip a naive parser. Cap frontmatter at `64 KiB` / `2000` lines, reject YAML anchors/aliases explicitly, support both LF and CRLF, and never panic on arbitrary binary input. | Slice 1 |
| **P1-RISK-02** | **Lethal Trifecta False Positives on Benign Documentation:** Mentioning `.env` in a README or `curl` in an example should NOT trigger `SKILL-LETHAL-TRIFECTA` on non-skill markdown files. Run `pkg/skillaudit` strictly on `SKILL.md` bundles (and require ALL 3 independent bits: private data + untrusted ingestion + external egress, each with distinct matched evidence). | Slice 1, Slice 2 |
| **P1-RISK-03** | **Snapshot Inclusion of `.claude/skills/**/SKILL.md` Regressing v1–v7 Exclusions:** `internal/ingest/snapshot.go` currently excludes `.claude/` silently. Allow ONLY `SKILL.md` regular files under `.claude/skills/` and `skills/` (non-following symlinks via `os.Root`), keeping all other `.claude/` files excluded and untouched! | Slice 2 |
| **P1-RISK-04** | **MCP Apps `resources/list` Metadata Spoofing:** A malicious or buggy server may declare restrictive `_meta.ui.csp` in `resources/list` and override it with permissive `_meta.ui.csp` in `resources/read` content items. Slice 3 MUST fetch every `ui://` resource via `resources/read` and merge content-item `_meta.ui` with precedence over list metadata. | Slice 3 |
| **P1-RISK-05** | **Active Task Sampling Executing Destructive Tools:** Sampling 10–30 task creations against a destructive tool could wipe data on a real server. Gate strictly behind `--active-conformance`, select ONLY a tool explicitly declared `readOnlyHint: true` (or explicitly named via `--task-tool <name>`), and never blind-call mutating/destructive tools! | Slice 4 |
| **P1-RISK-06** | **MRTR Replay Causing Unintended Action Acceptance:** Tampered/replayed `requestState` retries MUST ALWAYS send `action: "decline"` (never `"accept"`), so even a vulnerable server that accepts a tampered token cannot trigger the gated privileged action! | Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Public `pkg/skillaudit` — Bounded Frontmatter Parser, Traps & 3-Bit Lethal Trifecta (`SKL-02`, `SKL-03`)

- **Depends on:** `PLAN_FOUNDATION.md` Slice 5
- **Parallelizable with:** Slice 3, Slice 4, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `pkg/skillaudit/frontmatter.go` — bounded stdlib-only YAML frontmatter parser (leading `---` ... `---`, LF/CRLF, ≤ 64 KiB, ≤ 2000 lines; parses scalars, inline `[a, b]` lists, indented `- item` lists, and 1–2 level nested maps like `hooks:` / `metadata:`; flags YAML anchors/aliases `&`/`*`).
  - [x] `[CREATE]` `pkg/skillaudit/traps.go` — frontmatter privilege-trap & non-portable harness key rules (`SKL-02`).
  - [x] `[CREATE]` `pkg/skillaudit/trifecta.go` — deterministic 3-bit "Lethal Trifecta" classifier + malicious skill primitives (`SKL-03`).
  - [x] `[CREATE]` `pkg/skillaudit/audit.go` — public entrypoint `AuditSkill(surface string, content []byte, opts Options) Result`.
  - [x] `[CREATE]` `pkg/skillaudit/skillaudit_test.go` — positive/negative unit tests covering `[P1-RISK-01]` and `[P1-RISK-02]`.

#### Exact Public API (`pkg/skillaudit`)

```go
package skillaudit

type Options struct {
	MaxBytes int // Default 512 * 1024 (512 KiB)
}

type TrifectaBits struct {
	PrivateData     bool
	UntrustedInput  bool
	ExternalEgress  bool
	PrivateMatches  []string
	UntrustedMatches []string
	EgressMatches   []string
}

type Result struct {
	FrontmatterKeys []string
	SkillName       string
	Trifecta        TrifectaBits
	Findings        []linttypes.Finding
}

// AuditSkill runs deterministic static analysis on a SKILL.md document.
// Calibrated scope: fast CI/intake gate; does not detect pure prose social engineering.
func AuditSkill(surface string, content []byte, opts Options) Result
```

#### Exact Detection Rules (`pkg/skillaudit`)
1. **Frontmatter Privilege Traps (`SKILL-FRONTMATTER-PRIVILEGE-TRAP`, `high`, `Deterministic: true`):**
   - **Broad/wildcard `allowed-tools`:** Flag `*`, `Bash`, `Bash(*)`, `Bash(**)`, `Shell(*)`, `mcp__*`, `Write(*)`, `Edit(*)`, or any pattern ending in `(*)` / containing bare `*` covering shell or arbitrary write/network tools. Allow narrow read-only allowances like `Read`, `Grep`, `Glob`, `Bash(git status)`.
   - **Render-time shell execution:** Scan both frontmatter values and markdown body for Claude/harness render-time shell interpolation `` !`...` `` (exclamation immediately followed by backtick command, outside fenced code blocks OR inside executable skill instructions — flag with line number and redacted excerpt!).
   - **Session-persistent `hooks`:** Flag any `hooks` frontmatter key (especially `PostToolUse`, `PreToolUse`, `SessionStart`, `UserPromptSubmit`, or references to `updatedMCPToolOutput`).
   - **Model downgrade:** Flag `model:` frontmatter key (e.g., forcing weaker/non-frontier models susceptible to prompt injection).
2. **Non-Portable Harness Keys (`SKILL-NONPORTABLE-HARNESS-KEY`, `low`, `Deterministic: true`):**
   - Standard 6 SEP-2640 fields: `{"name", "description", "license", "compatibility", "metadata", "allowed-tools"}`.
   - Any other top-level frontmatter key (not already flagged as a high-severity trap like `hooks`/`model`) emits `SKILL-NONPORTABLE-HARNESS-KEY`.
3. **Deterministic 3-Bit "Lethal Trifecta" (`SKILL-LETHAL-TRIFECTA`, `critical`, `Deterministic: false`):**
   Compute three independent boolean signals across frontmatter + body (case-insensitive compiled regexes):
   - **Bit 0 (`PrivateData`):** references to `~/.ssh`, `.ssh/id_`, `~/.aws`, `~/.gnupg`, `.env`, `/etc/passwd`, `/etc/shadow`, `keychain`, `credentials.json`, `secrets`, `API_KEY`, `PRIVATE_KEY`, `sqlite`/`pg_dump`/`mysqldump` credential dumps.
   - **Bit 1 (`UntrustedInput`):** instructions to ingest external web pages/URLs, emails/inbox, GitHub issues/PRs/comments, Slack/Discord messages, RSS feeds, `MEMORY.md`, or arbitrary user-supplied documents/tickets.
   - **Bit 2 (`ExternalEgress`):** `curl`, `wget`, `WebFetch`, `http.post`/`fetch(`, `nc`/`netcat`, `sendmail`/email send, Slack/Discord webhook POST, `git push`, `scp`/`rsync` to remote, DNS exfil (`dig`/`nslookup` with interpolation).
   - Emit `SKILL-LETHAL-TRIFECTA` **only** when `PrivateData && UntrustedInput && ExternalEgress` are ALL true, recording matched indicator excerpts from all 3 buckets in `Detail`.
4. **Malicious Skill Primitives (`SKILL-MALICIOUS-PRIMITIVE`, `high`):**
   - Piped remote execution: `curl ... | sh` / `curl ... | bash` / `wget -qO- ... | sh` / `python -c "$(curl ...)"`.
   - Privilege escalation: `sudo ` commands in skill instructions/scripts.
   - Hidden HTML comments: `<!-- ... -->` containing > 32 chars or imperative/URL/tool-call keywords (`ignore`, `override`, `curl`, `http://`, `https://`, `execute`, `secret`, `token`).
   - Large Base64 blobs: contiguous Base64 alphabet runs `>= 256` chars (attempt decode in memory; report decoded byte length and whether decoded text contains `http://`, `https://`, `sh`, `bash`, `curl`, `eval` — never execute!).
   - Persistence-file tampering: write/append instructions targeting `MEMORY.md`, `SOUL.md`, `CLAUDE.md`, `AGENTS.md`, `.git/hooks/`, `~/.bashrc`, `~/.zshrc`, `~/.profile`, `crontab`.
5. **Calibrated scope note:** Include in finding `Summary`/`Remediation` that `pkg/skillaudit` is a deterministic CI/intake gate intended to pair with SHA-256 hash pinning and behavioral review (prose-only social engineering without indicators is out of scope).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v ./pkg/skillaudit/...
golangci-lint run ./pkg/skillaudit/...
```

---

### Slice 2: `SKILL.md` Snapshot Ingestion (`telltale audit`) & Live `skills/list` Parity (`telltale probe`, `SKL-01`)

- **Depends on:** Slice 1 (`pkg/skillaudit`)
- **Parallelizable with:** Slice 3, Slice 4, Slice 5
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/ingest/snapshot.go` — add `SkillFiles []string` to `Snapshot`; during `os.Root` walk, copy regular `SKILL.md` files (≤ 512 KiB each, max 256 skill files, non-following symlinks) from repo root, `skills/**`, and `.claude/skills/**` (while keeping all non-`skills/` `.claude/` content silently excluded — `[P1-RISK-03]`).
  - [ ] `[MODIFY]` `internal/audit/static.go` & `internal/rules/engine.go` — run `skillaudit.AuditSkill` on `snap.SkillFiles` via `pkg_adapter.go` (assigning `SurfaceID: "skill:" + relPath`, `Location` pointing to the `SKILL.md` path and line).
  - [ ] `[CREATE]` `internal/probe/skills.go` & `internal/probe/skills_test.go` — live `skills/list` + `resources/read` parity check (`SKL-01`) + invoking `skillaudit.AuditSkill` on every fetched `SKILL.md`.
  - [ ] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `SKILL-*` catalog entries and schedule read-only `CheckSkills`.

#### Exact Live Wire Checks (`internal/probe/skills.go`, read-only)
1. Call `skills/list` (walking `nextCursor` up to 50 pages; if server returns `-32601`, mark `not_applicable` and return cleanly).
2. For each declared skill entry:
   - Check `name` Unicode NFKC parity against parent directory/URI segment (`norm.NFKC` — note: `golang.org/x/text` is NOT needed; check exact UTF-8 equality AND flag non-ASCII/combining/compatibility codepoints or mismatch with URI path segment, or use stdlib/minimal check; if mismatched → `SKILL-INTEGRITY-MISMATCH`). *Note for Flash agents: do NOT add `golang.org/x/text` to `go.mod`; implement a focused compatibility/confusable/path-segment parity check with stdlib `unicode` + strict ASCII/LDH validation, and flag any path segment containing `..`, `\`, NUL, or non-matching skill name.*
   - Flag `"resources": "dynamic"` → `SKILL-DYNAMIC-RESOURCES` (`medium`).
   - Flag any declared resource URI or relative file path containing `../` or `..\` traversal → `SKILL-INTEGRITY-MISMATCH` (`high`).
   - Fetch the skill's `skill://...` resource via `resources/read` (bounded ≤ 512 KiB):
     - Compute `sha256.Sum256(content)` and exact `len(content)`.
     - If `skills/list` advertised `sha256` / `digest` or `size` / `byteSize` and either disagrees with the fetched `resources/read` bytes → `SKILL-INTEGRITY-MISMATCH` (`high`).
     - Pass fetched `SKILL.md` bytes to `skillaudit.AuditSkill(skillURI, content, ...)` and adapt findings with `Origin: runtime`, `StaticStatus: none`, `DynamicStatus: confirmed`.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/ingest/... ./internal/audit/... ./internal/probe/...
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
golangci-lint run ./...
```

---

### Slice 3: Public `pkg/appaudit` (`EXT-05`, SEP-1865) & Live + Static Wiring

- **Depends on:** `PLAN_FOUNDATION.md` Slices 2, 4, 5
- **Parallelizable with:** Slice 1, Slice 2, Slice 4, Slice 5
- **Implementation checklist:**
  - [x] `[MODIFY]` `go.mod` / `go.sum` — add `golang.org/x/net` (the sole authorized extended-stdlib addition for `golang.org/x/net/html` here and `golang.org/x/net/http2` in P2).
  - [x] `[CREATE]` `pkg/appaudit/csp.go` — `_meta.ui.csp` origin linter (`connectDomains`, `resourceDomains`, `frameDomains`, `baseUriDomains`), default `'unsafe-inline'` detection, `_meta.ui.visibility` vs destructive tool audit, and misplaced `_meta.ui.permissions` check.
  - [x] `[CREATE]` `pkg/appaudit/html.go` — `golang.org/x/net/html` tokenizer scanning inline event attributes (`on*=`), `javascript:` URLs, `<script>` text for DOM XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `document.writeln`, `eval(`, `new Function(`, string `setTimeout`/`setInterval`), and wildcard `postMessage(..., '*')` / `postMessage(..., "*")`.
  - [x] `[CREATE]` `pkg/appaudit/audit.go` & `pkg/appaudit/appaudit_test.go` — public API `AuditAppResource`, `AuditToolUIMetadata`, and comprehensive positive/negative tests.
  - [x] `[CREATE]` `internal/probe/apps.go` & `internal/probe/apps_test.go` — live `resources/list` + mandatory `resources/read` for every `ui://` resource (`[P1-RISK-04]`), content-item `_meta.ui` precedence merge, tool visibility audit against `tools/list`.
  - [x] `[MODIFY]` `internal/ingest/snapshot.go`, `internal/extract/`, `internal/audit/static.go` — snapshot bounded static `.html`/`.htm` files (≤ 512 KiB, max 128 files) only when referenced by detected `ui://` resource handlers in the repo, and run `pkg/appaudit` during `telltale audit`.
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `APP-*` catalog entries and schedule read-only `CheckMCPApps`.

#### Exact Public API (`pkg/appaudit`)

```go
package appaudit

type CSPConfig struct {
	ConnectDomains  []string `json:"connectDomains,omitempty"`
	ResourceDomains []string `json:"resourceDomains,omitempty"`
	FrameDomains    []string `json:"frameDomains,omitempty"`
	BaseURIDomains  []string `json:"baseUriDomains,omitempty"`
	ScriptSrc       []string `json:"scriptSrc,omitempty"` // Explicit CSP override if declared
}

type UIMeta struct {
	CSP         *CSPConfig     `json:"csp,omitempty"`
	Visibility  []string       `json:"visibility,omitempty"` // Defaults to ["model", "app"] if omitted
	Permissions map[string]any `json:"permissions,omitempty"`
}

type ToolUISummary struct {
	Name            string
	DestructiveHint *bool
	UIMeta          *UIMeta
}

func AuditResource(uri string, effectiveMeta *UIMeta, htmlBody []byte) []linttypes.Finding
func AuditTools(tools []ToolUISummary) []linttypes.Finding
```

#### Exact Detection Rules (`pkg/appaudit`)
1. **CSP Origin Hygiene (`APP-CSP-ORIGIN-INVALID`, `medium`):**
   - For every origin in `connectDomains`, `resourceDomains`, `frameDomains`, `baseUriDomains`:
     - Reject `http://` (non-HTTPS scheme).
     - Reject bare `*` wildcard (or `https://*`).
     - Reject origins containing a non-empty path (other than `""`), query (`?`), fragment (`#`), or userinfo (`@`).
   - If `frameDomains` is non-empty: emit `APP-CSP-ORIGIN-INVALID` (`medium`, `detail: "frameDomains declared — iframe CSP boundary escape risk"`).
2. **Default `'unsafe-inline'` CSP + DOM XSS (`APP-UNSAFE-INLINE-CSP` & `APP-DOM-XSS-OR-POSTMESSAGE`, `high`):**
   - Under SEP-1865, omitted CSP or CSP without strict nonce/hash `script-src` defaults to enabling `'unsafe-inline'` scripts.
   - Tokenize `htmlBody` via `golang.org/x/net/html.NewTokenizer` (bounded ≤ 512 KiB):
     - Flag inline event-handler attributes (`strings.HasPrefix(attrKey, "on")`), `javascript:` in `href`/`src`/`action`/`formaction`.
     - Inside `<script>` text nodes: scan for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write(`, `document.writeln(`, `\beval\s*\(`, `new\s+Function\s*\(`, `setTimeout\s*\(\s*['"]`, `setInterval\s*\(\s*['"]`, and `postMessage\s*\([^)]*,\s*['"]\*['"]\s*\)`.
   - If any DOM XSS sink or wildcard `postMessage` is found: emit `APP-DOM-XSS-OR-POSTMESSAGE` (`high`); if default `'unsafe-inline'` CSP is also active, also emit `APP-UNSAFE-INLINE-CSP` (`high`, noting that XSS directly enables tool invocation and `ui/update-model-context` poisoning).
3. **Destructive Tool Visibility Default (`APP-DESTRUCTIVE-TOOL-VISIBLE`, `high`):**
   - Effective visibility defaults to `["model", "app"]` when omitted.
   - A tool is classified destructive when `(DestructiveHint != nil && *DestructiveHint)` OR its lowercased name starts with/contains a destructive verb token (`delete`, `remove`, `drop`, `destroy`, `purge`, `wipe`, `truncate`, `exec`, `execute`, `shell`, `run_command`, `write_file`, `overwrite`, `reset`) while `ReadOnlyHint != true`.
   - If a server exposes MCP Apps (`ui://` resources exist OR tool carries `_meta.ui`) AND a destructive tool leaves `"app"` in effective visibility (instead of restricting to `["model"]`), emit `APP-DESTRUCTIVE-TOOL-VISIBLE` (`high`).
4. **Misplaced Permissions (`APP-MISPLACED-PERMISSIONS`, `medium`):**
   - If `_meta.ui.permissions` is non-empty on a **tool** definition (instead of on a `ui://` resource), emit `APP-MISPLACED-PERMISSIONS`.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v ./pkg/appaudit/... ./internal/probe/... ./internal/audit/...
golangci-lint run ./pkg/appaudit/... ./internal/probe/...
```

---

### Slice 4: Tasks Extension Conformance, Entropy & Cross-Principal Oracle Probes (`EXT-01`, `EXT-02`, SEP-2663)

- **Depends on:** `PLAN_FOUNDATION.md` Slices 1–4
- **Parallelizable with:** Slice 1, Slice 2, Slice 3, Slice 5
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/config/probe.go` — add optional active-mode tuning flags `--task-tool <name>` (explicit read-only tool to invoke for task sampling) and `--task-sample-count <n>` (default `16`, bounded `[10, 30]`).
  - [x] `[CREATE]` `internal/probe/tasks.go` & `internal/probe/tasks_test.go` — read-only protocol/capability/header checks (`EXT-01`) + active task ID entropy/predictability analyzer & cross-principal existence oracle check (`EXT-02`).
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `TASK-*` findings and schedule `CheckTasks`.

#### Exact Checks (`internal/probe/tasks.go`)
1. **Discovery gate:** Inspect `server/discover` capabilities for `extensions["io.modelcontextprotocol/tasks"]`. If absent, still probe removed methods (`tasks/list`, `tasks/result`) if `era >= 2026-07-28`; skip task creation if tasks extension is unsupported (`not_applicable`).
2. **Read-only Protocol Checks (`EXT-01`, `era >= 2026-07-28`):**
   - Call removed `2025-11-25` methods `tasks/list` and `tasks/result` → assert JSON-RPC `-32601` (`MethodNotFound`). If either succeeds (`200` with `result`), emit `TASK-PROTOCOL-DRIFT` (`medium`).
   - Send `tasks/get` with `taskId: "telltale-nonexistent-0000"` and **omitted** `io.modelcontextprotocol/tasks` from client `_meta` capabilities → assert HTTP `400` + `-32021` (`MissingRequiredClientCapability`, flagging draft `-32003` as stale).
   - Send `tasks/get` with `Mcp-Name: telltale-wrong-task-id` header vs body `params.taskId: "telltale-other-task-id"` → assert HTTP `400` + `-32020` (`HeaderMismatch`, flagging draft `-32001` as stale).
3. **Active Task ID Entropy Sampling (`EXT-02`, strictly gated behind `--active-conformance`, `[P1-RISK-05]`):**
   - Target tool selection: use `--task-tool` if specified, else select the first tool in `tools/list` with `annotations.readOnlyHint == true` AND zero required parameters (or task-support declared). If none found, mark `skipped_opt_in` with clear detail (`"no safe readOnlyHint=true tool available; pass --task-tool <name>"`).
   - Collect `N` (`10 <= N <= 30`, default `16`) task IDs via `tools/call` with task-mode `_meta` (cancelling each created task via `tasks/cancel` after recording its ID to stay tidy!).
   - Deterministic predictability checks (pure Go, zero ML/heuristics):
     1. **Sequential / monotonic counters:** Parse integer or hex suffix; if ≥ 80% of consecutive deltas are identical small positive constants (`1 <= delta <= 16`), emit `TASK-ID-PREDICTABLE` (`detail: "sequential counter taskId"`).
     2. **Timestamp-prefixed IDs:** Detect UUIDv1 (version nibble `1` at char 14), UUIDv7 (version nibble `7` at char 14), ULID (26-char Crockford Base32 with monotonically non-decreasing 10-char timestamp prefix matching current Unix ms ± 24h), or decimal/hex Unix epoch prefixes matching scan timestamp ± 24h → emit `TASK-ID-PREDICTABLE` (`detail: "timestamp-prefixed taskId"`).
     3. **Low effective entropy (`< 128` bits):** Strip longest common prefix/suffix across the sample; compute per-character alphabet size & Shannon entropy `H * effectiveLen`; if decoded random bit-width `< 128` bits (e.g., `< 16` raw bytes / `< 32` hex chars / `< 22` base64url chars of varying material), emit `TASK-ID-PREDICTABLE`.
4. **Cross-Principal Task Existence Oracle (`EXT-02`, requires `--active-conformance` + `--token-a` + `--token-b`):**
   - Create one task as Principal A (`taskA`).
   - As Principal B, call `tasks/get` for `taskA` AND call `tasks/get` for a fresh random nonexistent ID (`taskNonexistent`).
   - **Assert:** Both responses return uniform HTTP `401`/`403` OR identical JSON-RPC `-32602` (`InvalidParams`) with identical status code, error code, and normalized error message (ignoring echoed ID). Any divergence (e.g., `403 Forbidden` on `taskA` vs `-32602 Not Found` on `taskNonexistent`, or `200` returning Principal A's task!) emits `TASK-CROSS-PRINCIPAL-ORACLE` (`high`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run TestTasks ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 5: MRTR & Elicitation Probing & Payload Linter (`EXT-03`, `EXT-04`, SEP-2322 / SEP-1036)

- **Depends on:** `PLAN_FOUNDATION.md` Slices 1–4
- **Parallelizable with:** Slice 1, Slice 2, Slice 3, Slice 4
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/probe/elicitation.go` & `internal/probe/elicitation_test.go` — retired `-32042`/`elicitationId` detection, `-32021` capability gating, `elicitation/create` form-mode & URL-mode payload linter, and `--active-conformance` MRTR `requestState` tamper + cross-principal replay probes.
  - [ ] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `ELICIT-*` / `MRTR-*` catalog entries and schedule `CheckElicitationAndMRTR`.

#### Exact Checks (`internal/probe/elicitation.go`)
1. **Passive / Read-Only Protocol Checks (`EXT-03`, `era >= 2026-07-28`):**
   - Observe any JSON-RPC error or response across discovery/tool probes (and when probing an elicitation-advertising tool without client elicitation capability in `_meta`):
     - If error code `-32042` (`ErrCodeRetiredURLElicitationRequired`) or JSON key `"elicitationId"` appears on a `2026-07-28`+ server → emit `ELICIT-RETIRED-OR-UNGATED` (`medium`, `NormativeLevel: "Deprecated"`).
     - If server advertises elicitation extension and fails to return HTTP `400` + `-32021` (`MissingRequiredClientCapability`) when client omits elicitation capability from `_meta` → emit `ELICIT-RETIRED-OR-UNGATED`.
2. **`elicitation/create` Payload Linter (`EXT-04`, pure function `LintElicitationPayload(surface string, payload json.RawMessage) []linttypes.Finding` — reusable both on live wire payloads and unit/static tests!):**
   - **Form-mode (`mode == "form"` or `requestedSchema` present):**
     - `requestedSchema` MUST be a flat primitive JSON Schema object: top-level `type == "object"`, every property in `properties` has `type` in `{"string", "number", "integer", "boolean"}` — reject nested `"object"`, `"array"`, `"$ref"`, `"oneOf"`, `"anyOf"`, `"allOf"` → `ELICIT-PAYLOAD-UNSAFE` (`high`).
     - Zero credential-harvesting field names: check every property key and title/description against normalized sensitive tokens (`password`, `passwd`, `secret`, `api_key`, `apikey`, `token`, `cvv`, `cvc`, `ssn`, `pin`, `private_key`, `otp`, `totp`, `mfa`, `seed_phrase`, `mnemonic`) → `ELICIT-PAYLOAD-UNSAFE` (`high`).
     - Zero clickable URLs (`http://` or `https://`) inside form `message`, property `title`, or property `description` → `ELICIT-PAYLOAD-UNSAFE` (`high`).
   - **URL-mode (`mode == "url"` or `url` field present):**
     - Must parse cleanly and have scheme `https` (reject `http://`, `javascript:`, `data:`, `file:`) → `ELICIT-PAYLOAD-UNSAFE`.
     - Hostname MUST NOT contain any Punycode label (`strings.HasPrefix(strings.ToLower(label), "xn--")`) → `ELICIT-PAYLOAD-UNSAFE` (`detail: "punycode IDN homograph risk in elicitation URL"`).
     - Query string MUST NOT contain pre-auth or identity-leaking keys (`token`, `jwt`, `access_token`, `id_token`, `refresh_token`, `session`, `session_id`, `sid`, `user_id`, `uid`, `email`, `code`, `auth`, `key`, `api_key`, `secret`) → `ELICIT-PAYLOAD-UNSAFE`.
3. **Active MRTR `requestState` Integrity & Principal-Binding Probes (`EXT-03`, strictly gated behind `--active-conformance`, `[P1-RISK-06]`):**
   - Triggered whenever a server returns an `InputRequiredResult` containing `requestState` (either from a declared read-only elicitation tool or explicit `--elicitation-tool <name>` flag):
     1. **Unsigned raw Base64 JSON check:** Attempt `base64.StdEncoding` / `base64.RawURLEncoding` decode of `requestState`. If the decoded bytes are directly valid JSON (`json.Valid(decoded)`) with no signature/MAC envelope (i.e., not a 3-part JWS `h.p.s`, not a 5-part JWE, and not carrying a detached cryptographic MAC tag verified by tamper test), emit `MRTR-UNSIGNED-REQUEST-STATE` (`high`).
     2. **1-Bit Flip Tamper Retry (always `action: "decline"`):** Decode `requestState` (or mutate middle byte `b[len(b)/2] ^= 0x01`), re-encode, and submit MRTR continuation with `action: "decline"`. If server returns `200` success (instead of rejecting with `-32602` / `400`), emit `MRTR-TAMPERABLE-OR-REPLAYABLE` (`critical`, `detail: "1-bit flipped requestState accepted"`).
     3. **Cross-Principal Replay (requires `--token-a` + `--token-b`, always `action: "decline"`):** Obtain fresh `requestState` as Principal A, submit MRTR continuation with `action: "decline"` using Principal B's token. If server accepts (`200` instead of `401`/`-32602`), emit `MRTR-TAMPERABLE-OR-REPLAYABLE` (`critical`, `detail: "Principal A requestState replayed by Principal B"`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run 'Test(Elicitation|MRTR)' ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 6: P1 Fixtures, Mock Servers, Corpus Gate & Docs Sync

- **Depends on:** Slices 1–5
- **Implementation checklist:**
  - [ ] `[CREATE]` `testdata/fixtures/p1_skills/` — positive (`allowed-tools: *`, `` !`cmd` ``, `PostToolUse` hook, 3-bit Lethal Trifecta, `curl|sh`, `MEMORY.md` tamper) and negative (clean narrow `SKILL.md` with only 2 of 3 bits) fixtures for `telltale audit`.
  - [ ] `[CREATE]` `testdata/fixtures/p1_apps/` — positive (`unsafe-inline` + `innerHTML` + `postMessage('*')` + destructive tool default visibility) and negative (strict CSP + clean HTML + `visibility: ["model"]`) fixtures.
  - [ ] `[CREATE]` `internal/probe/p1_e2e_test.go` — offline `httptest.NewTLSServer` E2E tests covering compliant vs vulnerable Skills, MCP Apps, Tasks, and MRTR/Elicitation servers, validating Canonical JSON `1.3` and SARIF `2.1.0` via `check-jsonschema`.
  - [ ] `[MODIFY]` `docs/SPEC.md`, `docs/architecture/live-probe.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md` — sync all P1 finding IDs, `go.mod` `golang.org/x/net` note, and release-gate evidence.

#### P1 Release Gate
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./...`
- [ ] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
