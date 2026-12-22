#!/usr/bin/env python3
"""Deterministic, safe Claude Code -> Antigravity migration fixes.

Dry-run by default: prints a path/size/hash summary, never file contents, and writes nothing.
--apply writes only the safe subset, with a backup manifest that
--rollback can restore byte-for-byte. Hooks, permissions and MCP are
proposals only, never applied. Never executes repo code.
Exit 0 = ok/no-op, 1 = refusals or conflicts present, 2 = bad usage.
"""
import difflib, hashlib, json, os, re, shutil, sys, tempfile, time
from pathlib import Path

import importlib.util as _ilu
_spec = _ilu.spec_from_file_location(
    "antigravity_audit", Path(__file__).resolve().parent / "audit.py")
audit_mod = _ilu.module_from_spec(_spec); _spec.loader.exec_module(audit_mod)

TOOL_MAP = {
    "Read": ["read_file"], "Glob": ["read_file"], "Grep": ["read_file"],
    "Edit": ["edit_file"], "MultiEdit": ["edit_file"], "Write": ["write_file"],
    "Bash": ["run_command", "manage_task"],
    "WebSearch": ["search_web"], "WebFetch": ["search_web"],
}
AGY_MODELS = {"inherit", "flash", "pro"}
MAX_FILE = 1_000_000
MAX_TOTAL = 10_000_000
MAX_FILES = 500
SECRET_FILE = re.compile(r"(^\.env($|\.)|\.(pem|key|p12|pfx)$|credentials|id_rsa|id_ed25519|\.netrc$)", re.I)
BACKUP_DIR = ".antigravity-migration-backup"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def inside(root: Path, p: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


def has_secret(text: str) -> bool:
    return audit_mod.redact(text) != text


class Plan:
    def __init__(self, root):
        self.root = root
        self.actions = []    # {dst(rel), content(bytes), reason, overwrite(bool)}
        self.proposals = []  # strings, never applied
        self.refusals = []   # strings
        self.total = 0

    def add(self, dst_rel, content: bytes, reason):
        dst = self.root / dst_rel
        if not inside(self.root, dst.parent if not dst.exists() else dst):
            self.refusals.append(f"{dst_rel}: destination escapes project root; refused.")
            return
        # Refuse if any existing component of dst is a symlink.
        cur = self.root
        for part in Path(dst_rel).parts:
            cur = cur / part
            if cur.is_symlink():
                self.refusals.append(f"{dst_rel}: path component {part} is a symlink; refused.")
                return
        if len(content) > MAX_FILE:
            self.refusals.append(f"{dst_rel}: {len(content)} bytes exceeds {MAX_FILE} fix limit; refused.")
            return
        self.total += len(content)
        if self.total > MAX_TOTAL or len(self.actions) >= MAX_FILES:
            self.refusals.append(f"{dst_rel}: fix size/count limit exceeded; refused.")
            return
        if dst.exists():
            if dst.read_bytes() == content:
                return  # idempotent no-op
            self.refusals.append(
                f"{dst_rel}: already exists with different content; refusing to overwrite. "
                "Merge manually, then re-run.")
            return
        self.actions.append({"dst": dst_rel, "content": content, "reason": reason, "overwrite": False})

    def modify(self, dst_rel, content: bytes, reason):
        """Modify an existing file we own the transformation of (CLAUDE.md import)."""
        dst = self.root / dst_rel
        if dst.is_symlink() or not inside(self.root, dst):
            self.refusals.append(f"{dst_rel}: symlink or escapes root; refused.")
            return
        if dst.exists() and dst.read_bytes() == content:
            return
        self.actions.append({"dst": dst_rel, "content": content, "reason": reason, "overwrite": dst.exists()})


def read_src(plan, p: Path):
    """Read a source file safely; return bytes or None (refusal recorded)."""
    rel = str(p.relative_to(plan.root))
    if p.is_symlink() or not inside(plan.root, p):
        plan.refusals.append(f"{rel}: symlink or escapes project root; not copied.")
        return None
    if SECRET_FILE.search(p.name):
        plan.refusals.append(f"{rel}: looks like a secret file; never copied.")
        return None
    if p.stat().st_size > MAX_FILE:
        plan.refusals.append(f"{rel}: exceeds {MAX_FILE}-byte fix limit; not copied.")
        return None
    data = p.read_bytes()
    if b"\x00" in data[:8192]:
        plan.refusals.append(f"{rel}: binary content; not copied.")
        return None
    if has_secret(data.decode(errors="ignore")):
        plan.refusals.append(f"{rel}: contains a secret-looking value; not copied. Remove it, then re-run.")
        return None
    return data


def copy_tree(plan, src_dir: Path, dst_rel: str, transform=None, all_or_nothing=False):
    if all_or_nothing:
        for folder in sorted(d for d in src_dir.iterdir() if d.is_dir()):
            before_actions, before_refusals = len(plan.actions), len(plan.refusals)
            copy_tree(plan, folder, str(Path(dst_rel)/folder.name), transform=transform)
            if len(plan.refusals) > before_refusals:
                del plan.actions[before_actions:]
                plan.refusals.append(
                    f"{folder.relative_to(plan.root)}: skill not copied whole (a file was refused); "
                    "fix the refused file, then re-run. Partial skills are never copied.")
        return
    for p in sorted(src_dir.rglob("*")):
        if p.is_dir():
            if p.is_symlink():
                plan.refusals.append(f"{p.relative_to(plan.root)}: symlinked directory; not copied.")
            continue
        if not p.is_file() and not p.is_symlink():
            continue
        data = read_src(plan, p)
        if data is None:
            continue
        rel = p.relative_to(src_dir)
        if transform:
            data = transform(p, data)
            if data is None:
                continue
        plan.add(str(Path(dst_rel) / rel), data, f"copy {p.relative_to(plan.root)}")


def transform_agent(plan, p: Path, data: bytes):
    text = data.decode(errors="ignore").lstrip("\ufeff").replace("\r\n","\n").replace("\r","\n")
    fm = audit_mod.frontmatter(text)
    rel = p.relative_to(plan.root)
    if not fm.get("name") or not fm.get("description"):
        plan.refusals.append(f"{rel}: agent missing name/description; cannot invent them. Add them, then re-run.")
        return None
    tools = [t for t in re.findall(r"[A-Za-z_]+", fm.get("tools", ""))]
    unknown = [t for t in tools if t not in TOOL_MAP and t not in
               {"read_file", "edit_file", "write_file", "run_command", "manage_task", "search_web"}]
    if unknown:
        plan.refusals.append(f"{rel}: unknown tool names {unknown}; a misspelled tool can hang a subagent. Fix manually.")
        return None
    mapped = []
    for t in tools:
        for m in TOOL_MAP.get(t, [t]):
            if m not in mapped:
                mapped.append(m)
    lines = text.splitlines(keepends=True)
    out, in_fm, tools_written, in_tools_list = [], False, False, False
    for i, line in enumerate(lines):
        if i == 0 and line.strip() == "---":
            in_fm = True; out.append(line); continue
        if in_fm and line.strip() == "---":
            if mapped and not tools_written:
                out.append("tools: " + ", ".join(mapped) + "\n")
            in_fm = False; out.append(line); continue
        if in_fm and re.match(r"tools\s*:", line):
            tools_written = True; in_tools_list = True
            if mapped:
                out.append("tools: " + ", ".join(mapped) + "\n")
            # skip following YAML list items for tools
            continue
        if in_fm and in_tools_list and re.match(r"\s*-\s+", line):
            if line.strip().lstrip("- ").strip() in tools:
                continue
            in_tools_list = False
        elif in_fm and in_tools_list and line.strip() and not line.startswith((" ","\t")):
            in_tools_list = False
        if in_fm and re.match(r"model\s*:", line):
            model = line.split(":", 1)[1].strip().strip("\"'")
            if model in AGY_MODELS:
                out.append(line)
            # else drop: deterministic, avoids inventing a tier
            continue
        out.append(line)
    return "".join(out).encode()


def build_plan(root: Path) -> Plan:
    plan = Plan(root)
    claude_md, agents_md = root / "CLAUDE.md", root / "AGENTS.md"
    # 1. Rules: AGENTS.md import stub
    if claude_md.is_file() and not agents_md.exists():
        data = read_src(plan, claude_md)
        if data is not None:
            if len(data) == 0:
                plan.add("AGENTS.md", b"# Project rules\n", "create AGENTS.md stub (CLAUDE.md was empty)")
                plan.modify("CLAUDE.md", b"@AGENTS.md\n", "CLAUDE.md imports AGENTS.md")
            elif len(data) > audit_mod.RULE_LIMIT:
                plan.refusals.append(
                    f"CLAUDE.md is {len(data)} bytes (>24,000); moving it wholesale would truncate. "
                    "Split into rules/skills first.")
            else:
                plan.add("AGENTS.md", data, "shared rules move to AGENTS.md (Antigravity ignores CLAUDE.md)")
                if not any(r.startswith("AGENTS.md:") for r in plan.refusals):
                    plan.modify("CLAUDE.md", b"@AGENTS.md\n", "CLAUDE.md becomes an import of AGENTS.md")
    elif claude_md.is_file() and agents_md.is_file():
        try:
            same = claude_md.resolve() == agents_md.resolve()
        except Exception:
            same = False
        text = claude_md.read_text(errors="ignore")
        if not same and not re.search(r"(?m)^@(?:\./)?AGENTS\.md\s*$", text.replace("\r\n","\n")):
            if has_secret(text):
                plan.refusals.append("CLAUDE.md contains a secret-looking value; not modified.")
            else:
                plan.modify("CLAUDE.md", ("@AGENTS.md\n\n" + text).encode(),
                            "prepend @AGENTS.md import to stop rule drift")
    # 2. Skills: copy whole folders
    if (root / ".claude/skills").is_dir():
        copy_tree(plan, root / ".claude/skills", ".agents/skills", all_or_nothing=True)
    # 3. Agents: copy with deterministic tool/model translation
    if (root / ".claude/agents").is_dir():
        copy_tree(plan, root / ".claude/agents", ".agents/agents",
                  transform=lambda p, d: transform_agent(plan, p, d) if p.suffix == ".md" else d)
    # 4. Commands -> workflows only when no Claude-only placeholders
    cmd_dir = root / ".claude/commands"
    if cmd_dir.is_dir():
        for p in sorted(cmd_dir.rglob("*.md")):
            data = read_src(plan, p)
            if data is None:
                continue
            text = data.decode(errors="ignore")
            if re.search(r"\$ARGUMENTS|\$[0-9]|!`|@\{", text):
                plan.proposals.append(
                    f"{p.relative_to(root)}: uses Claude placeholders/shell injection; "
                    "convert to an Antigravity workflow manually (not deterministic).")
                continue
            plan.add(str(Path(".agents/workflows") / p.relative_to(cmd_dir)), data,
                     f"copy command {p.relative_to(root)} as workflow")
    # 5. Rules: copy only if trigger already present
    rules_dir = root / ".claude/rules"
    if rules_dir.is_dir():
        for p in sorted(rules_dir.rglob("*.md")):
            data = read_src(plan, p)
            if data is None:
                continue
            if not audit_mod.frontmatter(data.decode(errors="ignore")).get("trigger"):
                plan.proposals.append(
                    f"{p.relative_to(root)}: .agents/rules files need a 'trigger' in frontmatter; "
                    "choose the activation rule yourself, then copy. Not applied.")
                continue
            plan.add(str(Path(".agents/rules") / p.relative_to(rules_dir)), data,
                     f"copy rule {p.relative_to(root)}")
    # 6. Hooks / permissions / MCP: proposals only
    for s in (root / ".claude/settings.json", root / ".claude/settings.local.json"):
        if not s.is_file():
            continue
        try:
            data = json.loads(s.read_text())
        except Exception:
            plan.proposals.append(f"{s.relative_to(root)}: unparseable JSON; fix manually.")
            continue
        if not isinstance(data, dict):
            continue
        if data.get("hooks"):
            plan.proposals.append(
                f"{s.relative_to(root)}: hooks do not import. Rewrite each in .agents/hooks.json "
                "with Antigravity events/matchers, then trigger each on purpose. Proposal only — "
                "hook semantics are not deterministic and a broken user hook fails open.")
        perms = data.get("permissions") or {}
        if isinstance(perms, dict) and perms:
            sugg = []
            for bucket in ("allow", "ask", "deny"):
                for rule in perms.get(bucket, []) or []:
                    if isinstance(rule, str):
                        m = re.match(r"Bash\(([^)]*)\)", rule)
                        if m:
                            inner = m.group(1).strip()
                            inner = re.sub(r"[:\s]\*$", "", inner).strip()
                            sugg.append(f"{bucket}: {rule} -> command({inner})")
            plan.proposals.append(
                f"{s.relative_to(root)}: permissions are proposal-only (translation can widen access). "
                + ("Suggested: " + "; ".join(sugg) + ". " if sugg else "")
                + "Apply manually in Antigravity, then test allow/ask/deny with harmless commands.")
    if (root / ".mcp.json").exists():
        plan.proposals.append(
            ".mcp.json: decide scope before /migrate-agent-settings; workspace servers can land "
            "in a global plugin. Not moved automatically.")
    return plan


def render_diff(plan: Plan) -> str:
    """Summary only: never print file contents (they may hold secrets
    in formats no redactor can enumerate)."""
    out = []
    for a in plan.actions:
        out.append(f"- {a['dst']} — {a['reason']} "
                   f"({len(a['content'])} bytes, sha256 {sha(a['content'])[:12]}…)")
    return "\n".join(out)

def apply_plan(plan: Plan):
    stamp = time.strftime("%Y%m%dT%H%M%S")
    backup = plan.root / BACKUP_DIR / stamp
    n = 1
    while backup.exists():
        n += 1
        backup = plan.root / BACKUP_DIR / f"{stamp}-{n}"
    backup.mkdir(parents=True)
    (plan.root / BACKUP_DIR / ".gitignore").write_text("*\n")
    manifest = {"created": [], "overwritten": [], "applied_at": stamp}
    try:
        for a in plan.actions:
            dst = plan.root / a["dst"]
            if dst.exists():
                saved = backup / a["dst"]
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dst, saved)
                manifest["overwritten"].append(
                    {"path": a["dst"], "before_sha256": sha(dst.read_bytes()),
                     "after_sha256": sha(a["content"])})
            else:
                manifest["created"].append(
                    {"path": a["dst"], "after_sha256": sha(a["content"])})
            dst.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(dst.parent), prefix=".fix-tmp-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(a["content"])
                os.replace(tmp, dst)
            except Exception:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
    except Exception:
        rollback(plan.root, backup, manifest, force=True)
        raise
    (backup / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return backup / "manifest.json", manifest


def _safe_manifest_path(root: Path, backup: Path, rel):
    """Manifest is untrusted repo content. Only plain relative paths that
    resolve inside root (and whose backup copy resolves inside backup),
    with no symlink components, may be touched."""
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute():
        return None, None
    if ".." in Path(rel).parts:
        return None, None
    p, saved = root / rel, backup / rel
    if not inside(root, p) or not inside(backup, saved):
        return None, None
    for base in (root, backup):
        cur = base
        for part in Path(rel).parts:
            cur = cur / part
            if cur.is_symlink():
                return None, None
    return p, saved


def rollback(root: Path, backup: Path, manifest: dict, force=False):
    problems = []
    if not isinstance(manifest, dict):
        return ["manifest is not an object; nothing rolled back."]
    for entry in manifest.get("created", []):
        if not isinstance(entry, dict):
            problems.append("malformed manifest entry; skipped."); continue
        p, _saved = _safe_manifest_path(root, backup, entry.get("path"))
        if p is None:
            problems.append(f"{entry.get('path')!r}: path escapes project or is unsafe; not deleted.")
            continue
        if not p.exists():
            continue
        if not force and sha(p.read_bytes()) != entry.get("after_sha256"):
            problems.append(f"{entry['path']}: changed since apply; not deleted.")
            continue
        p.unlink()
    for entry in manifest.get("overwritten", []):
        if not isinstance(entry, dict):
            problems.append("malformed manifest entry; skipped."); continue
        p, saved = _safe_manifest_path(root, backup, entry.get("path"))
        if p is None:
            problems.append(f"{entry.get('path')!r}: path escapes project or is unsafe; not restored.")
            continue
        if p.exists() and not force and sha(p.read_bytes()) != entry.get("after_sha256"):
            problems.append(f"{entry['path']}: changed since apply; not restored.")
            continue
        if saved.exists():
            if entry.get("before_sha256") and sha(saved.read_bytes()) != entry["before_sha256"]:
                problems.append(f"{entry.get('path')}: saved copy hash mismatch; not restored.")
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(saved, p)
    for entry in manifest.get("created", []):
        if isinstance(entry, dict):
            pp, _ = _safe_manifest_path(root, backup, entry.get("path"))
            if pp is not None:
                d = pp.parent
                while d != root and d.is_dir() and not any(d.iterdir()):
                    d.rmdir(); d = d.parent
    return problems


def main(argv):
    flags = {a for a in argv[1:] if a.startswith("--")}
    args = [a for a in argv[1:] if not a.startswith("--")]
    if "--rollback" in flags and len(args) == 2:
        args = args[:1]
    if len(args) != 1 or flags - {"--apply", "--rollback", "--json"}:
        print("usage: fix.py <project-dir> [--apply] | fix.py <project-dir> --rollback <manifest>")
        return 2
    root = Path(args[0]).resolve()
    if not root.is_dir():
        print(f"not a directory: {root}")
        return 2
    if "--rollback" in flags:
        # manifest path is the arg after --rollback in original argv
        try:
            manifest_path = Path(argv[argv.index("--rollback") + 1]).resolve()
        except Exception:
            print("usage: fix.py <project-dir> --rollback <manifest.json>")
            return 2
        if not inside(root, manifest_path) or manifest_path.name != "manifest.json":
            print("refused: manifest must be inside the project backup directory.")
            return 2
        try:
            manifest = json.loads(manifest_path.read_text())
        except Exception:
            print("refused: manifest is not valid JSON; nothing rolled back.")
            return 2
        problems = rollback(root, manifest_path.parent, manifest)
        for p in problems:
            print(f"- REFUSED {audit_mod.redact(p)}")
        print("Rollback complete." if not problems else "Rollback partial; see refusals above.")
        return 1 if problems else 0

    plan = build_plan(root)
    if "--json" in flags:
        print(json.dumps({
            "actions": [{"path": a["dst"], "reason": a["reason"]} for a in plan.actions],
            "proposals": plan.proposals, "refusals": plan.refusals}, indent=2))
    else:
        print(f"# Migration fix plan ({'APPLY' if '--apply' in flags else 'dry-run, nothing written'}): {root.name}\n")
        if plan.actions:
            print(render_diff(plan))
        else:
            print("No safe deterministic fixes to apply.")
        if plan.proposals:
            print("\n## Proposals (never auto-applied)")
            for p in plan.proposals:
                print(f"- {audit_mod.redact(p)}")
        if plan.refusals:
            print("\n## Refused (unsafe or ambiguous)")
            for r in plan.refusals:
                print(f"- {audit_mod.redact(r)}")
    if "--apply" in flags and plan.actions:
        manifest_path, _ = apply_plan(plan)
        print(f"\nApplied {len(plan.actions)} fix(es). Backup manifest: {manifest_path}")
        print(f"Rollback: python3 scripts/fix.py {root} --rollback {manifest_path}")
        findings = audit_mod.audit(root)
        remaining = [f for f in findings if f[0] in ("BLOCKER", "WARN")]
        print(f"\nPost-fix re-audit: {len(remaining)} blocker/warning finding(s) remain "
              "(proposals/manual checks are expected to remain).")
        for sev, code, msg in remaining:
            print(f"- [{sev}] {code}: {audit_mod.redact(msg)}")
    return 1 if plan.refusals else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
