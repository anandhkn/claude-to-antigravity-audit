# Changelog

## 0.2.9 — 2026-12-22

- README: "Quick install" section with the `npx skills add` command,
  what it copies, and how to remove it with `npx skills remove`.
  Docs only; no script changes. 102/102 tests.

## 0.2.8 — 2026-12-22

Real-run fixes from a large project:
- `.claude/worktrees/` skipped by default, every skipped worktree listed.
- `--exclude <pattern>` (repeatable) prunes big folders from the scan.
- Scan-cap finding now names which checks may be incomplete.
- Findings on symlinked files name the real target file.
- Permissions-syntax issue grouped into one finding across
  settings.json and settings.local.json.
- CLAUDE.md size checked against the 24,000-byte rule limit even when
  AGENTS.md already exists.
- 10 regression tests added; 102/102 tests. audit.py stays read-only.

## 0.2.7 — 2026-12-22

- Checked-against agy bumped to 1.6.2 after rechecking the 1.6.2
  changelog: permission ask-over-allow behaviour already matched the
  audit text; imported-plugin manual check now also covers the 1.6.2
  plugin-hooks review step. Docs check date updated to 2026-12-22.
- audit.py docstring fixed after rename find-and-replace slip;
  trademark disclaimer added to README.

## 0.2.0 — 21 Dec 2026
- Scope clarified 21 Dec 2026: Antigravity App + CLI only, not Gemini CLI
  (README + SKILL.md; no behaviour change).
- Safe fixes (`scripts/fix.py`): dry-run diff by default, `--apply`
  with backup manifest + `--rollback`, idempotent, post-fix re-audit,
  conflict/secret/symlink refusal. Hooks/permissions/MCP proposal-only.
- Security: secret redaction in all output, include containment
  (never reads outside repo), read/scan/time caps, binary handling,
  prompt-injection treated as data.
- Version discipline: VERSION + metadata.json, stale-agy warning,
  claims table with sources/dates.
- Packaging: install/uninstall scripts, CI workflow, release checklist.
- Corpus: 17 public repos audited read-only; false positives/negatives
  found there fixed. Behaviour simulations 109/109 (labelled simulation).

## 0.1.0 — 21 Dec 2026
- Initial audit skill + read-only checker, 5 fixtures, adversarial fixes.

- 21 Dec 2026: signed-in Antigravity CLI 1.6.1 triggering verified on a synthetic repo; read-only hashes unchanged. App remains unverified.

## 0.2.1 — 21 Dec 2026
Independent-review fixes: 2 highs (rollback path escape, secret leak) and 9 mediums; 74/74 tests.

## 0.2.2 — 21 Dec 2026
Summary-only dry-run, BOM agent fix, import-path hardening, docs correction.

## 0.2.3 — 21 Dec 2026
L1-L11 and claims/hygiene cleanup.

## Licence — 21 Dec 2026
MIT chosen by maintainer; LICENSE added, LICENSE-DECISION.md removed.

## 0.2.4 — 21 Dec 2026
M-A, M-B, L-B, L-C, L-D, L-E fixes.

## App verification — 21 Dec 2026
Maintainer ran the synthetic repo in the Antigravity App: skill triggered, audit script ran, 2 blockers / 0 warnings / 5 manual checks, no files modified, asked before fixes.

## 0.2.5 — 22 Dec 2026
Independent review found install.py --uninstall trusted every path in
.install-manifest.json: a planted manifest could point outside the skill
folder (.., absolute paths, symlink parents) and delete files there if
the hash matched. Uninstall (and install-time manifest reads) now apply
the same containment check as fix.py rollback: plain relative paths
resolving inside the skill folder, no symlink components; malformed
manifests are refused cleanly. 5 regression tests added; 92/92 tests.
Also: .gitignore added, maintainer files excluded from the public pack.

## 0.2.6 — 22 Dec 2026
Renamed from `antigravity-migration-audit` to
`claude-to-antigravity-audit` before public release, so the source
(Claude Code) is visible in the name itself. Skill name, install
folder, plugin name, repo name and docs updated; audit/fix behaviour
unchanged. Backup folder name (`.antigravity-migration-backup/`)
kept as-is so existing rollback manifests keep working.
