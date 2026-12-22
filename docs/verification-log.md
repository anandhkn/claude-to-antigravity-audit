# Verification log — Claude to Antigravity audit skill

How this pack was tested, what was verified, and what was not.
User-facing instructions are in the top-level README.

Audit a Claude Code project before or after migrating to Antigravity:
what the official importer skips, and what may fail silently.
Facts checked against Google's Antigravity docs on 20 Dec 2026.

**Scope: Antigravity only — the Antigravity App and Antigravity CLI
(`agy`). Not Gemini CLI.** Gemini CLI uses different files and concepts
(`GEMINI.md`, `.gemini/settings.json`, TOML commands, policies, Trusted
Folders, extensions), so this pack's checks do not apply to it. No Gemini
CLI mode unless users ask after release (decision: 21 Dec 2026).

## Install

Project mode: `python3 -I scripts/install.py <existing-project-dir>`
installs into `<project>/.agents/skills/claude-to-antigravity-audit/`.
Plugin mode (preferred for untrusted repos):
`python3 -I scripts/install.py --plugin <output-dir>`, then validate with
`agy plugin validate <output-dir> --strict`. Uninstall with
`--uninstall <project-dir>` / `--uninstall-plugin <output-dir>`; modified
files are kept. Run the audit with
`python3 -I <absolute-path>/scripts/audit.py <project-dir>`.

## What's here
- `SKILL.md` — the audit-and-guide skill (read-only first, approval
  before changes). Angle: catches what the importer silently skips.
- `scripts/audit.py` — read-only checker. Usage:
  `python3 scripts/audit.py <project-dir>` (exit 1 = findings).
- `tests/fixtures/` — seven cases (01-07); `tests/run_tests.py` runs the full
  suite (fixtures, fix lifecycle, security, packaging).
- `scripts/fix.py` — safe deterministic fixes (see below).
- `scripts/install.py` — project/plugin install + manifest uninstall.
- `VERSION`, `metadata.json`, `CHANGELOG.md`,
  `LICENSE` (MIT), CI workflow.

## Test report (run locally, 21 Dec 2026)
| Fixture | Result |
| --- | --- |
| 01-clean-claude-only | BLOCKER workspace-claude-md-ignored |
| 02-messy-project | 10 findings: unmoved skill/agent/rules, missing skill description, Claude tool names + model, hooks in settings.json, Bash() permissions, .mcp.json goes global |
| 03-already-migrated | No file-level findings, manual checks still listed (exit 0) |
| 04-broken-hook | BLOCKER hook-script-missing, fail-open warning |
| 05-oversized-and-bad-agent | BLOCKER 24,508-byte AGENTS.md, unmoved agent, missing name/description, Claude tool names |

Read-only verified: fixture hashes identical before/after all runs.

Adversarial retest 21 Dec 2026: malformed/non-object settings JSON,
malformed hooks.json with a missing absolute script path, `.claude/skills`
as a file, YAML list-style agent `tools:`, symlink loop, empty dir and a
5 MB CLAUDE.md. Fixed crashes/misses found there (non-object JSON,
non-directory asset paths, unparseable hooks, absolute hook paths,
list-style tools); all cases now report cleanly with no stderr.

Antigravity CLI check 21 Dec 2026: official installer script inspected
before running (downloads from Google's release server, SHA512-verifies),
installed agy 1.6.1 headlessly in a Linux VM. `--version`, `--help`,
`plugin list` and `agents` run unauthenticated. A headless prompt in a
temp repo with this skill under `.agents/skills/` stops at:
"Error: authentication required. Run 'agy' to log in, then retry."
Triggering was later verified in signed-in Antigravity CLI 1.6.1 on a synthetic repo (21 Dec 2026); App triggering verified 21 Dec 2026 on synthetic repo.

## Not yet verified — do not post claims about these
- Signed-in Antigravity App behaviour on a real repo. Triggering was
  verified in both the App and signed-in agy 1.6.1 CLI on synthetic
  repos (21 Dec 2026): 2 blockers, 0 warnings, 5 manual checks,
  no repo files changed.
- Workspace trust, plugin-disabled state, hook firing, permission
  behaviour — listed as manual checks, never auto-passed.

## Release-grade push: items 1–3 (21 Dec 2026)

### 1. Signed-in E2E boundary (agy 1.6.1, unauthenticated)
Official installer inspected, installed headlessly in scratch HOME.
NEW: wrapping this skill as a plugin, `agy plugin validate --strict`
passes (`skills: 1`, only a no-logo note) and correctly warns/fails
strict when `description:` is removed — frontmatter is loader-valid.
Plugin install/list/disable/enable/uninstall and `mcp list/add/remove`
all work unauthenticated. BUT loose `.agents/skills/` copy is surfaced
by no listing command, workspace agents are not surfaced, and every
prompt path (stdin, `-p`, ACP `session/new`) stops at Google sign-in.
App cannot run in this headless VM. **CLI and App triggering verified on synthetic repos.**

### 2. Real-repo corpus (17 public repos, read-only)
anthropics/claude-code, obra/superpowers, wshobson/agents,
affaan-m/everything-claude-code, disler/claude-code-hooks-mastery,
VoltAgent/awesome-claude-code-subagents, davila7/claude-code-templates,
getsentry/sentry, n8n-io/n8n, modelcontextprotocol/servers, cline/cline,
trailofbits/skills, astral-sh/ruff, openai/codex, langchain-ai/langchain,
facebook/react, anthropics/skills. Path-filtered extracts only; no repo
code executed, nothing copied into this pack. No crashes; ~50ms/repo.
Verified true positives incl. 58,060B AGENTS.md (mcp/servers), hooks in
Claude settings in 6 repos, symlink/import-only patterns handled.
False positives/noise found and fixed: dangling-symlink counterpart
counted "not moved", per-file BLOCKER flood (now aggregated per kind),
double WARN per agent (now merged), duplicate frontmatter checks via
symlinked dirs (now deduped), 0-byte CLAUDE.md BLOCKER (now INFO),
mcp-global WARN on migrated repos (now INFO when .agents/ exists).
False negatives found and fixed: `.claude/commands/` unchecked,
agents in subdirectories, nested CLAUDE.md/.claude dirs, plugin-layout
repos reporting "clean" (now INFO scope note), oversized CLAUDE.md
pre-migration, near-limit rule headroom, non-importing settings keys
(enabledPlugins/statusLine/...). Corpus had zero occurrences of
.agents/hooks.json, GEMINI.md, rule includes, missing descriptions —
fixtures remain sole coverage there.

### 3. Behaviour simulations (local, labelled simulation)
109/109 checks: hook contract (allow/deny/ask/`{}`=allow; invalid JSON,
crash, missing/non-executable script, timeout, unrecognized decision
all fail open per official hooks docs), MCP stdio handshake + config
shape taxonomy, permission Deny>Ask>Allow incl. `Bash(git *)` literal-copy
trap (never matches; use `command(git)`), 24,000-byte truncation after
`@[label](path)` expansion, Restricted Mode table vs workspace-trust
docs. Simulations prove the documented contracts are implementable;
they prove nothing about Antigravity internals.
Audit upgrades from this: expanded rule-size measurement (raw 43B →
30,011B fixture), GEMINI.md/.agents rule locations + trigger check,
structured hooks.json parsing (enabled:false skipped, Claude matcher,
timeout, executable bit, $HOME handling), MCP config parsing,
non-Bash permission forms + translation traps, full Restricted Mode
manual-check table. New synthetic fixtures 06/07; all 7 fixtures pass,
read-only hash-verified.

### Safe claim wording
"Fixture-, adversarial- and corpus-tested (17 public repos), read-only
verified; SKILL.md frontmatter passes `agy plugin validate --strict`
(agy 1.6.1); triggering tested in signed-in Antigravity CLI 1.6.1 and the
Antigravity App on synthetic repos (21 Dec 2026)." Do NOT claim
real-repo App behaviour or "foolproof"; both remain unverified.

## Release-grade push: steps 4–7 (21 Dec 2026)

### 4. Safe fixes (`scripts/fix.py`)
Dry-run diff by default (writes nothing, hash-verified in tests).
`--apply` writes only the deterministic subset — AGENTS.md import
stub, whole skill folders, agents with tool-name translation
(Read/Glob/Grep→read_file, Edit/MultiEdit→edit_file, Write→write_file,
Bash→run_command+manage_task, WebSearch/WebFetch→search_web) and
Claude model names dropped, placeholder-free commands→workflows,
trigger-bearing rules — with a backup manifest under
`.antigravity-migration-backup/`, post-fix re-audit, and
`--rollback <manifest>` restoring original hashes. Second apply is a
no-op. Hooks/permissions/MCP are proposals only (permission
suggestions shown, e.g. `Bash(npm test) -> command(npm test)`, never
applied). Differing existing files, secrets, escaping symlinks,
binary and oversized files are refused.

### 5. Security hardening
Repo content is data, not instructions (SKILL.md + injection fixture
test). Dry-run prints path/size/hash only, never contents; secret redaction in findings (tokens/keys/passwords/env
values/URL credentials/private keys). Includes and symlinks never
read outside the repo — flagged instead. Audit/fix never execute
repo hook/MCP/plugin code. Caps: 2MB single-file read, 400KB expanded
rule text, 20k scan entries, 20s deadline, 1MB/10MB/500-file fix
limits. Binary/malformed inputs, including rollback manifests, report cleanly without tracebacks.

### 6. Version discipline
`VERSION` 0.2.6, `metadata.json` checked-against block, `CHANGELOG.md`.
Audit header prints pack version, docs-check date and validated agy
version, and warns when an installed agy is newer than 1.6.1
(stale-knowledge warning; tested via version override).

### 7. Packaging
`scripts/install.py`: project mode (`.agents/skills/...`), plugin
mode (`plugin.json` + `skills/...`, the layout that passed
`agy plugin validate --strict` on agy 1.6.1), manifest-based
uninstall that keeps user-modified files, idempotent reinstall,
overwrite refusal. CI workflow runs `tests/run_tests.py`.
Licence: MIT — see `LICENSE`.

### Test evidence (21 Dec 2026)
`agy plugin validate --strict` re-run on the v0.2.0 plugin layout
(agy 1.6.1, 21 Dec 2026): PASSED (skills 1; only no-logo note);
negative control with `description:` removed correctly failed strict
(exit 1). Note: agy binary is 353MB and the installer stages under
$HOME/.cache — installing with HOME on a 512MB tmpfs (/tmp) truncates
it and exec fails with Input/output error; install on real disk.

`tests/run_tests.py`: 92 passed, 0 failed (22 Dec 2026; 87 at v0.2.4) — 7 fixtures audit
exit/read-only/no-traceback, fix dry-run/apply/idempotent/rollback
hash restoration, conflict refusal, secret/symlink/injection/binary
adversarial cases, stale-version warning, install/uninstall/plugin.

## Claims table
| Claim | Source | Checked |
| --- | --- | --- |
| Importer moves global, skips project setup | Google Antigravity migration docs | 20 Dec 2026 |
| Workspace CLAUDE.md ignored; AGENTS.md + @AGENTS.md import | Google Antigravity rules/migration docs | 20 Dec 2026 |
| Rule files truncate at 24,000 bytes after include expansion | Google Antigravity rules docs | 20 Dec 2026 |
| Broken user/workspace hooks fail open | Google Antigravity hooks docs | 20 Dec 2026 |
| Restricted Mode blocks repo MCP/hooks/agents/workflows; rules/skills load | Google workspace-trust docs | 20–21 Dec 2026 |
| Permission precedence Deny > Ask > Allow; Bash() trap | Google permissions docs + local simulation | 20–21 Dec 2026 |
| Frontmatter passes `agy plugin validate --strict` | agy 1.6.1, local run | 21 Dec 2026 |
| Corpus/false-positive behaviour | 17 public repos, read-only local audit | 21 Dec 2026 |
| Signed-in CLI triggering | agy 1.6.1 synthetic-repo run | 21 Dec 2026 |
| Signed-in App triggering | Synthetic-repo run (2 blockers, 0 warnings, 5 manual checks, no files modified) | 21 Dec 2026 |

Updated safe claim: "Fixture-, adversarial- and corpus-tested
(17 public repos), read-only verified, safe-fix lifecycle tested
(dry-run/apply/rollback/idempotent), frontmatter passes
`agy plugin validate --strict` (agy 1.6.1), triggering tested in
signed-in Antigravity CLI 1.6.1 on a synthetic repo; App verified 21 Dec 2026;
licence MIT."

## Independent review fixes (v0.2.1, 21 Dec 2026)
Two highs fixed: rollback manifest paths are untrusted and cannot escape
the repo/backup (absolute, `..`, resolving outside, or symlink components
refused); secret redaction/detection covers quoted JSON keys, live/test
keys and `--password value` forms, so apply refuses copying them.
Nine mediums fixed: broken-symlink crash, agent warning that never
cleared, backup-folder self-warning (+ `.gitignore`), MCP warning
downgrade, CRLF/BOM frontmatter, `@./AGENTS.md` import, planted-module
execution (`python3 -I`, unexpected-file install refusal), install
symlink escape, and silent no-op upgrade. Regression test per repro;
87/87 pass. App triggering verified 21 Dec 2026 on synthetic repo; licence MIT.

## v0.2.2 (21 Dec 2026)
Dry-run prints path/size/hash only, never contents; extra secret formats redacted/refused; hook warnings omit commands; BOM/CRLF agents translated correctly; fix.py loads audit.py by explicit path (no sys.path); SKILL.md evidence/version corrected. 87/87 tests.

## v0.2.3 (21 Dec 2026)
Low issues L1-L11 fixed; claims made consistent (CLI triggering verified, App verified 21 Dec 2026); install section added. 87/87 tests. Licence MIT (added after this entry).

## v0.2.4 (21 Dec 2026)
M-A duplicate tools key and M-B partial skill copies fixed; L-B/L-C/L-D/L-E cleared. 87/87 tests. MIT.

## v0.2.5 (22 Dec 2026)
Uninstall manifest containment fixed: planted `.install-manifest.json`
paths (`..`, absolute, symlink parents) can no longer delete files
outside the skill folder; malformed manifests refused cleanly.
92/92 tests. MIT.

## v0.2.6 (22 Dec 2026)
Pre-release rename to `claude-to-antigravity-audit`; behaviour
unchanged. Full test suite rerun plus fresh-extraction install,
audit, fix dry-run, plugin-mode and uninstall checks on the
renamed pack.
Rename re-verification (22 Dec 2026): `agy plugin validate
--strict` passed on agy 1.6.2 for the renamed plugin layout, with a
negative control (description removed) correctly failing. Signed-in
Antigravity CLI 1.6.2 triggering re-verified on a synthetic repo
with the renamed skill installed: audit + fix dry-run, 2 blockers /
0 warnings / 5 manual checks, asked before applying, all file hashes
identical before and after; signed out and isolated profile deleted
afterwards. App triggering under the new name not yet re-run —
renamed App retest pack prepared for the maintainer.
Checked-version bump (22 Dec 2026, v0.2.7): agy 1.6.2 changelog
rechecked against audit rules. Relevant changes: saved allow no
longer overrides ask (audit text already stated ask wins); /plugin
hooks review step added (imported-plugin manual check updated);
mcpconfig comment/BOM parsing fix and plugin-import exit-code fix
do not change audit findings. CHECKED_AGY bumped to 1.6.2 and docs
check date to 2026-12-22, so 1.6.2 users no longer get the
newer-than-checked warning.

v0.2.8 real-run fixes (22 Dec 2026): worktree skip+listing, --exclude,
cap-detail, symlink target naming, grouped permissions finding and
CLAUDE.md size check implemented in audit.py with 10 regression tests;
suite 102 passed / 0 failed. Read-only behaviour unchanged (fixture
hash checks still in suite).

