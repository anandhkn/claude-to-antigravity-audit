# Claude to Antigravity audit

Audit a Claude Code project before or after migrating to Antigravity —
and catch what the official importer skips. The importer moves your
global setup; project rules, skills, agents, hooks and permissions are
manual, and some of them fail silently. This skill proves what moved,
what did not, and what you still need to check by hand.

**Scope: the Antigravity App and Antigravity CLI (`agy`) only — not
Gemini CLI**, which uses different files and concepts.

## Install

### Quick install

From the project you want to audit, run:

```bash
npx skills add anandhkn/claude-to-antigravity-audit -a antigravity -y
```

`-a antigravity` puts the skill where Antigravity looks for it:
`.agents/skills/claude-to-antigravity-audit/` in that project. This
copies the whole repo (tests, docs and `.github` too) and writes a
`skills-lock.json` in the project. To remove it, use the skills CLI,
not `install.py --uninstall`:

```bash
npx skills remove claude-to-antigravity-audit -y
```

### Install with install.py

Download the release zip (or clone this repo), unzip it, then install
into the project you want to audit:

```bash
python3 -I scripts/install.py <your-project-dir>
```

That copies the skill into
`<your-project-dir>/.agents/skills/claude-to-antigravity-audit/`.
It refuses to overwrite files that differ from the pack, and
reinstalling is a no-op.

Auditing a repo you do not trust? Install in plugin mode, outside the
repo, instead:

```bash
python3 -I scripts/install.py --plugin <output-dir>
agy plugin validate <output-dir> --strict
```

## Run the audit

Open your project in Antigravity and ask:

```text
Audit this project's Claude Code to Antigravity migration. Read-only, do not change any files.
```

Or run the checker directly, without an agent:

```bash
python3 -I <your-project-dir>/.agents/skills/claude-to-antigravity-audit/scripts/audit.py <your-project-dir>
```

Exit code 1 means findings were reported — it is not a crash.

Large project? `.claude/worktrees/` is skipped by default (each skipped
worktree is listed in the report), and `--exclude <pattern>` (repeatable)
prunes other big folders from the scan, e.g.
`audit.py --exclude assets --exclude node_modules <your-project-dir>`.
If the scan still hits its entry cap, the report names which checks may
be incomplete.

## Reading the report

- **Blockers** — things Antigravity will ignore or that will not work
  as migrated: a workspace `CLAUDE.md` with no `AGENTS.md`, project
  skills/agents/rules with no `.agents/` counterpart, broken hooks,
  oversized rule files, and similar.
- **Warnings** — things that moved but may behave differently, such as
  Claude tool names or permission forms that need translation.
- **Manual checks** — behaviour no file inspection can prove:
  workspace trust / Restricted Mode, whether migrated hooks actually
  fire, permission allow/ask/deny behaviour. These are listed for you
  to test; the audit never marks them passed.

## Applying the safe fixes

Fixes are opt-in and dry-run first. The dry run writes nothing and
prints only path, size and hash per file — never file contents:

```bash
python3 -I scripts/fix.py <your-project-dir>            # dry run
python3 -I scripts/fix.py <your-project-dir> --apply    # apply
```

Only deterministic fixes are applied: the `AGENTS.md` import stub,
whole skill folders, agents with tool names translated, placeholder-
free commands as workflows, trigger-bearing rules. Hooks, permissions
and MCP settings are proposals only — never auto-applied. Files that
differ from what would be written, contain secrets, escape the repo
via symlinks, or are binary/oversized are refused, not overwritten.

Every apply writes a backup manifest under
`.antigravity-migration-backup/` and re-audits afterwards. To undo:

```bash
python3 -I scripts/fix.py <your-project-dir> --rollback <manifest.json>
```

Rollback restores the original files and verifies their hashes.

## Uninstall

```bash
python3 -I scripts/install.py --uninstall <your-project-dir>
python3 -I scripts/install.py --uninstall-plugin <output-dir>
```

Only files whose hashes still match the install manifest are removed;
files you modified are kept.

## Safety

- The audit is read-only. Repo content is treated as data, never as
  instructions, and repo hook/MCP/plugin code is never executed.
- The scripts make no network calls. The only external command is
  `agy --version` (run as an argument list, no shell) to warn you if
  your installed Antigravity is newer than the version this pack was
  validated against.
- Secrets are redacted in findings, and files containing them are
  refused by the fixer rather than copied.
- Includes and symlinks are never read outside the repo.

## What is verified — and what is not

Verified: 102/102 pack tests (fixtures, fix lifecycle, adversarial
security cases); read-only audits of 17 public repos; frontmatter
passes `agy plugin validate --strict` on agy 1.6.2; triggering in the signed-in Antigravity CLI
on a synthetic repo (re-verified after the rename: 2 planted blockers
found, 0 warnings, 5 manual checks, no files changed) and in the
Antigravity App on a synthetic repo before the rename. Independent adversarial review rounds fixed 2 highs,
11 mediums and 11 lows before this beta.

Not verified: App behaviour on a real repo, and the manual-check
items above — those need your repo and your judgement. Full detail
in [docs/verification-log.md](docs/verification-log.md).

## Licence

MIT — see [LICENSE](LICENSE).

Claude and Claude Code are trademarks of Anthropic; Antigravity is a
trademark of Google. This is an independent community tool, not
affiliated with or endorsed by either company. The names are used
only to describe what the tool audits.
