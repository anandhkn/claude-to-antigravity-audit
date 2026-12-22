#!/usr/bin/env python3
"""Read-only Claude Code to Antigravity migration audit.

Inspects a project directory and reports what the official importer
will skip or what may fail silently. Never writes to the target and
never executes anything found in it.
Exit 0 = no findings, 1 = findings, 2 = bad usage.
"""
import fnmatch, json, os, re, shutil, subprocess, sys, time
from pathlib import Path

CLAUDE_TOOLS = {"Read","Glob","Grep","Edit","MultiEdit","Write","Bash","WebSearch","WebFetch"}
AGY_MODELS = {"inherit","flash","pro"}
RULE_LIMIT = 24000
INC = re.compile(r"@\[([^\]]*)\]\(([^)]+)\)")
MAX_READ = 2_000_000          # bytes read from any single repo file
MAX_EXPANDED = 400_000        # expanded rule text cap while measuring
MAX_SCAN = 20_000             # directory entries scanned per audit
DEADLINE_S = 20               # wall-clock budget; audit reports what it has
CHECKED_AGY = "1.6.2"         # agy version this pack was validated against
CHECKED_DOCS = "2026-12-22"   # Antigravity docs check date
PACK_VERSION = "0.2.8"

_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b"), "[REDACTED]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)([\"']?\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret)\b[\"']?\s*[:=]\s*)([\"'])(?:(?!\2).){4,}?\2"), r"\1\2[REDACTED]\2"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret)\b(\s*[:=]\s*)([^\s\"',}]{4,})"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(--(?:password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|secret|client[_-]?secret)(?:=|\s+))(\"[^\"]+\"|'[^']+'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?m)^([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*=)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"([a-z][a-z0-9+.-]*://[^/@\s:]+:)([^/@\s]+)(@)"), r"\1[REDACTED]\3"),
    (re.compile(r"(?i)([\"']?\b(?:token|_authToken|auth)\b[\"']?\s*[:=]\s*)([\"'])(?:(?!\2).){4,}?\2"), r"\1\2[REDACTED]\2"),
    (re.compile(r"(?i)(\bAuthorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"https://hooks\.slack\.com/services/\S+"), "[REDACTED SLACK WEBHOOK]"),
    (re.compile(r"(?i)(\bcurl\b[^\n]*?\s-u\s+)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(_authToken\s*=\s*)\S+"), r"\1[REDACTED]"),
]

def redact(text):
    """Strip secret-looking values from anything we print. Repo content
    is untrusted data: findings must never echo credentials back."""
    if not isinstance(text, str):
        text = str(text)
    for pat, repl in _SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text

def read_capped(path, limit=MAX_READ):
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit + 1)
    except Exception:
        return ""
    return data[:limit].decode(errors="ignore")

def agy_version():
    """Detect installed agy version without trusting repo content.
    Env override exists for tests. Returns tuple or None."""
    raw = os.environ.get("ANTIGRAVITY_AUDIT_AGY_VERSION", "")
    if not raw:
        exe = shutil.which("agy")
        if not exe:
            return None
        try:
            raw = subprocess.run([exe, "--version"], capture_output=True,
                                 text=True, timeout=3).stdout
        except Exception:
            return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
    return tuple(int(x) for x in m.groups()) if m else None

def stale_warning():
    v = agy_version()
    checked = tuple(int(x) for x in CHECKED_AGY.split("."))
    if v and v > checked:
        return (f"Installed agy {'.'.join(map(str, v))} is newer than {CHECKED_AGY}, "
                f"the version this pack was validated against (docs checked {CHECKED_DOCS}). "
                "Findings may be stale; refresh the pack before trusting them.")
    return None
FM = re.compile(r"\A---\n.*?\n---\n?", re.S)

def frontmatter(text):
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    m = re.match(r"^---\n(.*?)\n---", text, re.S)
    if not m: return {}
    out = {}; current = None
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith((" ","\t","-")):
            k, v = line.split(":", 1); current = k.strip(); out[current] = v.strip().strip("\"'")
            if out[current] in (">", "|", ">-", "|-"): out[current] = ""
        elif current and line.strip().lstrip("- ").strip():
            # YAML block scalars and list items (e.g. tools: followed by "- Read")
            out[current] = (out[current] + " " + line.strip().lstrip("- ").strip()).strip()
    return out

def expand_rule(path, stack=(), depth=0, problems=None, root=None):
    """Expanded rule text after @[label](path) includes.

    Docs: limit applies after expansion, relative paths resolve from the
    rule file's directory, ~/ expands, included frontmatter is stripped,
    plain @filename does not inline. Expansion depth, cycle and missing
    handling are UNDOCUMENTED; we recurse, stop cycles, record problems.
    """
    problems = [] if problems is None else problems
    try: path = Path(path).resolve()
    except Exception: problems.append(f"unresolvable:{Path(path).name}"); return "", problems
    if path in stack:
        problems.append("cycle:" + "->".join(p.name for p in stack + (path,)))
        return "", problems
    if not path.is_file():
        problems.append(f"missing:{path.name}")
        return "", problems
    if depth > 5:
        problems.append(f"include-depth-exceeded:{path.name}")
        return "", problems
    text = read_capped(path)
    if depth > 0:
        text = FM.sub("", text, count=1)
    def repl(m):
        raw = m.group(2).strip()
        if "://" in raw:
            problems.append(f"url-include:{raw.split(chr(63))[0]}"); return ""
        if raw.startswith("~") or os.path.isabs(raw):
            # Never read outside the repo during audit; flag instead.
            problems.append(f"outside-repo-include:{raw}")
            return ""
        target = path.parent / raw
        try:
            target.resolve().relative_to((root or path.parent).resolve())
        except Exception:
            problems.append(f"outside-repo-include:{raw}")
            return ""
        return expand_rule(target, stack + (path,), depth + 1, problems, root=root)[0]
    out = INC.sub(repl, text)
    if len(out) > MAX_EXPANDED:
        problems.append("expanded-size-capped")
        out = out[:MAX_EXPANDED]
    return out, problems

def audit(root: Path, excludes=()):
    f = []  # (severity, code, message)
    def add(sev, code, msg): f.append((sev, code, msg))
    def rel(p):
        try: return str(Path(p).relative_to(root))
        except Exception: return str(p)
    claude_md, agents_md = root/"CLAUDE.md", root/"AGENTS.md"
    same_file = False
    if claude_md.exists() and agents_md.exists():
        try: same_file = claude_md.resolve() == agents_md.resolve()
        except Exception: pass
    def _outside(p):
        if not p.is_symlink(): return False
        try: p.resolve().relative_to(root.resolve()); return False
        except Exception: return True
    def link_note(p):
        # Findings name the real file when the flagged path is a symlink
        # into the project, so the suggested fix points at the source.
        if not Path(p).is_symlink(): return ""
        try:
            target = Path(p).resolve().relative_to(root.resolve())
        except Exception:
            return ""
        return f" (symlink to {target})"
    if _outside(claude_md):
        add("WARN","claude-md-symlink-outside","CLAUDE.md is a symlink resolving outside the project; not read.")
    elif claude_md.exists() and claude_md.stat().st_size == 0 and not agents_md.exists():
        add("INFO","workspace-claude-md-empty","CLAUDE.md is empty; nothing to migrate from it.")
    elif claude_md.exists() and not agents_md.exists() and not _outside(claude_md):
        if claude_md.stat().st_size > RULE_LIMIT:
            add("WARN","claude-md-oversized-premigration",
                f"CLAUDE.md is {claude_md.stat().st_size} bytes; moving it wholesale to AGENTS.md would truncate at 24,000. Split it first.")
        add("BLOCKER","workspace-claude-md-ignored",
            "CLAUDE.md exists but AGENTS.md does not. Antigravity ignores workspace CLAUDE.md; "
            "put shared rules in AGENTS.md and make CLAUDE.md import it with @AGENTS.md.")
    if (claude_md.exists() and agents_md.exists() and not same_file
            and not _outside(claude_md) and claude_md.stat().st_size > RULE_LIMIT):
        add("WARN","claude-md-oversized",
            f"CLAUDE.md is {claude_md.stat().st_size} bytes, over Antigravity's 24,000-byte rule limit; "
            "if its rules move to AGENTS.md they would truncate there. Split it first.")
    if claude_md.exists() and agents_md.exists() and not same_file and not re.search(r"(?m)^@(?:\./)?AGENTS\.md\s*$", read_capped(claude_md).replace("\r\n","\n")):
        add("WARN","claude-md-not-importing-agents",
            "Both CLAUDE.md and AGENTS.md exist but CLAUDE.md does not import @AGENTS.md; the two can drift.")
    # Rule files: measured AFTER @[label](path) include expansion
    rule_files = [root/"AGENTS.md", root/"GEMINI.md", root/".agents/AGENTS.md", root/".agents/GEMINI.md"]
    for d in (root/".agents/rules", root/".agent/rules"):
        if d.is_dir(): rule_files += sorted(d.glob("*.md"))
    seen = set()
    for p in rule_files:
        if p.is_symlink():
            try: inside_root = p.resolve().relative_to(root.resolve())
            except Exception: inside_root = None
            if inside_root is None:
                add("WARN","rule-file-symlink-outside", f"{rel(p)} is a symlink resolving outside the project; not read.")
                continue
        if not p.is_file(): continue
        try: rp = p.resolve()
        except Exception: rp = p
        if rp in seen: continue
        seen.add(rp)
        raw = p.stat().st_size
        text, problems = expand_rule(p, root=root)
        expanded = len(text.encode())
        if expanded > RULE_LIMIT:
            add("BLOCKER","rule-file-oversized",
                f"{rel(p)} is {raw} bytes raw, {expanded} bytes after @[label](path) include expansion "
                f"(>24,000); Antigravity truncates rule files, so the end may be cut off. "
                "Expansion depth is undocumented; measured recursively.")
        if RULE_LIMIT*0.85 < expanded <= RULE_LIMIT:
            add("WARN","rule-file-near-limit", f"{rel(p)} expanded size {expanded} bytes is within 15% of the 24,000 limit; little headroom.")
        for prob in sorted(set(problems)):
            add("WARN","rule-include-problem",
                f"{rel(p)} include problem: {prob}. Missing/cyclic include handling is undocumented; fix the include.")
        if p.parent.name == "rules" and ".agents" in p.parts:
            if not frontmatter(read_capped(p)).get("trigger"):
                add("WARN","rule-missing-trigger",
                    f"{rel(p)} has no 'trigger' in frontmatter; .agents/rules files require one to activate.")
    # Project assets the importer skips
    for kind in ("skills","agents","rules","commands"):
        src, dst = root/".claude"/kind, root/".agents"/kind
        if src.is_dir():
            missing, dangling = [], []
            for item in sorted(src.iterdir()):
                cp = dst/item.name
                if os.path.lexists(cp):
                    if cp.is_symlink() and not cp.exists(): dangling.append(item.name)
                elif kind == "commands" and (root/".agents/workflows"/item.name).exists():
                    pass
                else: missing.append(item.name)
            if missing:
                ex = ", ".join(m + link_note(src/m) for m in missing[:3]) + ("…" if len(missing)>3 else "")
                add("BLOCKER",f"project-{kind}-not-moved",
                    f"{len(missing)} item(s) in .claude/{kind}/ have no .agents/{kind}/ counterpart ({ex}); the importer skips project setup.")
            for name in dangling:
                add("WARN","counterpart-dangling-symlink",
                    f".agents/{kind}/{name} is a dangling symlink; its target does not resolve in this checkout.")
    # Partial skill copies
    if (root/".claude/skills").is_dir() and (root/".agents/skills").is_dir():
        for folder in sorted(d for d in (root/".claude/skills").iterdir() if d.is_dir()):
            copy = root/".agents/skills"/folder.name
            if copy.is_dir():
                src_n = sum(1 for f in folder.rglob("*") if f.is_file())
                dst_n = sum(1 for f in copy.rglob("*") if f.is_file())
                if dst_n < src_n:
                    add("WARN","skill-partially-copied",
                        f".agents/skills/{folder.name} has {dst_n} of {src_n} files from .claude/skills/{folder.name}; it is not fully migrated.")
    # Skill / agent frontmatter (Antigravity side if present, else Claude side)
    seen_sk = set()
    for base in (root/".agents/skills", root/".claude/skills"):
        if base.is_dir():
            for sk in sorted(base.glob("*/SKILL.md")):
                if _outside(sk): continue
                try: rk = sk.resolve()
                except Exception: rk = sk
                if rk in seen_sk: continue
                seen_sk.add(rk)
                if not frontmatter(read_capped(sk)).get("description"):
                    add("WARN","skill-missing-description",
                        f"{rel(sk)}{link_note(sk)} has no description in frontmatter; Antigravity needs it to know when to use the skill.")
    seen_ag = set()
    for base in (root/".agents/agents", root/".claude/agents"):
        if base.is_dir():
            for ag in sorted(base.rglob("*.md")):
                if _outside(ag): continue
                if base == root/".claude/agents" and (root/".agents/agents"/ag.relative_to(base)).exists():
                    continue  # Claude-side original rightly keeps Claude names
                try: rk = ag.resolve()
                except Exception: rk = ag
                if rk in seen_ag: continue
                seen_ag.add(rk)
                text = read_capped(ag); fm = frontmatter(text)
                issues = []
                for field in ("name","description"):
                    if not fm.get(field): issues.append(f"missing '{field}'")
                tools = set(re.findall(r"[A-Za-z_]+", fm.get("tools",""))) & CLAUDE_TOOLS
                if tools: issues.append(f"Claude tool names {sorted(tools)} (translate: Read/Glob/Grep->read_file, Edit->edit_file, Write->write_file, Bash->run_command+manage_task, WebSearch/WebFetch->search_web; a misspelled tool can hang a subagent)")
                model = fm.get("model","")
                if model and model not in AGY_MODELS: issues.append(f"model '{model}' (use inherit, flash, pro, or remove)")
                if issues:
                    add("WARN","agent-frontmatter-issues", f"{rel(ag)}{link_note(ag)}: " + "; ".join(issues) + ".")
    # Hooks / permissions left in Claude settings
    _perm_files, _perm_forms, _perm_trap = [], set(), False
    for s in (root/".claude/settings.json", root/".claude/settings.local.json"):
        if s.exists():
            try: data = json.loads(read_capped(s))
            except Exception: add("WARN","settings-unparseable", f"{rel(s)} is not valid JSON."); continue
            if not isinstance(data, dict):
                add("WARN","settings-unparseable", f"{rel(s)} is valid JSON but not an object."); continue
            if data.get("hooks"):
                add("BLOCKER","hooks-in-claude-settings",
                    f"{rel(s)} defines hooks; settings.json hooks do not import. "
                    "Rewrite project hooks in .agents/hooks.json, one by one, and trigger each on purpose.")
            extra_keys = sorted(set(data) & {"enabledPlugins","extraKnownMarketplaces","statusLine","enableAllProjectMcpServers","enabledMcpjsonServers"})
            if extra_keys:
                add("WARN","settings-keys-not-imported",
                    f"{rel(s)} sets {extra_keys}; these Claude settings do not import — recreate equivalents manually if needed.")
            perms = json.dumps(data.get("permissions",{}))
            forms = {m for m in ("Bash(","Read(","Edit(","Write(","WebFetch(","WebSearch(","mcp__") if m in perms}
            if forms:
                _perm_files.append(rel(s)); _perm_forms |= forms
                if re.search(r"Bash\([^)]*\s\*\)", perms) or "Bash(" in perms and ":*)" in perms:
                    _perm_trap = True
    if _perm_files:
        extra = ""
        if _perm_trap:
            extra = (" Trap: Bash(git *) copied literally to command(git *) never matches; "
                     "use command(git). Mid-pattern wildcards need per-token regex: forms.")
        add("WARN","permissions-claude-syntax",
            f"{' and '.join(_perm_files)} use Claude permission syntax {sorted(_perm_forms)}; Antigravity uses command(...) etc. "
            "Rewrite and test allow/ask/deny with harmless commands. Note: a broad Ask beats a more specific Allow." + extra)
    # Antigravity hooks: structured parse
    hooks = root/".agents/hooks.json"
    if hooks.exists():
        raw = read_capped(hooks)
        try: hdata = json.loads(raw)
        except Exception:
            add("WARN","hooks-unparseable", ".agents/hooks.json is not valid JSON; Antigravity may ignore it.")
            hdata = None
        if hdata is not None:
            interp = {"python","python3","node","bash","sh","powershell","pwsh","cmd","deno","bun","ruby","perl"}
            def check_command(cmd):
                toks = re.findall(r'"[^"]+"|\'[^\']+\'|\S+', cmd)
                toks = [t.strip("\"'") for t in toks]
                if not toks: return
                direct = True; ref = toks[0]
                if Path(ref).name.lower().removesuffix(".exe") in interp and len(toks) > 1:
                    direct = False
                    ref = next((t for t in toks[1:] if not t.startswith("-")), "")
                    if not ref: return
                if "$" in ref and not ref.startswith(("$HOME/","${HOME}/")):
                    add("WARN","hook-script-unverifiable",
                        f".agents/hooks.json hook uses a variable path ({ref}); cannot verify it exists from files. (command not shown: it may contain secrets)")
                    return
                ref_exp = ref.replace("${HOME}","~").replace("$HOME","~")
                p = Path(os.path.expanduser(ref_exp))
                if not p.is_absolute(): p = root/ref_exp
                # Only path-like refs are checkable; bare names may be on PATH
                if "/" not in ref_exp and "\\" not in ref_exp: return
                if not p.exists():
                    add("BLOCKER","hook-script-missing",
                        f".agents/hooks.json references {ref}, which does not exist. Your own broken hook fails open: "
                        "it is logged, ignored, and the tool runs anyway. Fix it and trigger it on purpose.")
                elif direct and not os.access(p, os.X_OK):
                    add("BLOCKER","hook-script-not-executable",
                        f".agents/hooks.json runs {ref} directly but it is not executable; a non-executable user hook fails open.")
            def walk(node):
                if isinstance(node, dict):
                    if node.get("enabled") is False: return
                    m = node.get("matcher")
                    if isinstance(m, str) and m in CLAUDE_TOOLS:
                        add("WARN","hook-claude-matcher",
                            f".agents/hooks.json matcher '{m}' is a Claude tool name; Antigravity matchers use its own tool names (e.g. run_command). It may never fire.")
                    t = node.get("timeout")
                    if isinstance(t,(int,float)) and (t <= 0 or t > 3600):
                        add("WARN","hook-timeout-suspicious",
                            f".agents/hooks.json timeout {t} looks wrong (default 30s); a timed-out user hook fails open.")
                    c = node.get("command")
                    if isinstance(c, str): check_command(c)
                    for v in node.values(): walk(v)
                elif isinstance(node, list):
                    for v in node: walk(v)
            walk(hdata)
    # MCP configs: parse shape, never spawn servers
    for mcp in (root/".mcp.json", root/"mcp_config.json", root/".agents/mcp_config.json"):
        if not mcp.exists(): continue
        try: mdata = json.loads(read_capped(mcp))
        except Exception:
            add("WARN","mcp-config-unparseable", f"{rel(mcp)} is not valid JSON."); continue
        if not isinstance(mdata, dict) or not isinstance(mdata.get("mcpServers"), dict):
            add("WARN","mcp-config-shape", f"{rel(mcp)} has no mcpServers object."); continue
        for name, entry in sorted(mdata["mcpServers"].items()):
            if not isinstance(entry, dict):
                add("WARN","mcp-entry-shape", f"{rel(mcp)} server '{name}' is not an object."); continue
            has_cmd, has_url = bool(entry.get("command")), bool(entry.get("serverUrl") or entry.get("url"))
            if has_cmd == has_url:
                add("WARN","mcp-entry-transport",
                    f"{rel(mcp)} server '{name}' must set exactly one of command (stdio) or serverUrl (remote).")
            if "args" in entry and not (isinstance(entry["args"], list) and all(isinstance(a,str) for a in entry["args"])):
                add("WARN","mcp-entry-args", f"{rel(mcp)} server '{name}' args must be a list of strings.")
            blob = json.dumps(entry)
            vars_ = sorted(set(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", blob)))
            if vars_:
                add("WARN","mcp-env-vars",
                    f"{rel(mcp)} server '{name}' references variables {vars_}; an imported plugin can start disabled until values are filled in.")
    # Nested CLAUDE.md (skip docs/examples/templates/locales noise)
    skip_parts = {".antigravity-migration-backup","docs","examples","example","templates","template","locales","locale","i18n","node_modules",".git"}
    nested = []
    _deadline = time.monotonic() + DEADLINE_S
    _scanned = [0]
    _capped = [False]
    def _excluded(dirpath, d):
        rel_dir = os.path.relpath(os.path.join(dirpath, d), root)
        return any(fnmatch.fnmatch(d, pat) or fnmatch.fnmatch(rel_dir, pat)
                   or fnmatch.fnmatch(rel_dir, pat.rstrip("/") + "/*")
                   for pat in excludes)
    def _walk():
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # .claude/worktrees/ holds full checkouts; scanning them
            # duplicates every nested finding and eats the scan cap.
            dirnames[:] = [d for d in dirnames
                           if d not in skip_parts
                           and not (d == "worktrees" and Path(dirpath).name == ".claude")
                           and not _excluded(dirpath, d)
                           and not os.path.islink(os.path.join(dirpath, d))]
            _scanned[0] += len(dirnames) + len(filenames)
            if _scanned[0] > MAX_SCAN or time.monotonic() > _deadline:
                _capped[0] = True
                return
            yield Path(dirpath), dirnames, filenames
    _entries = list(_walk())
    _wt = root/".claude/worktrees"
    if _wt.is_dir():
        _names = sorted(d.name for d in _wt.iterdir() if d.is_dir())
        if _names:
            add("INFO","worktrees-skipped",
                f"Skipped .claude/worktrees/ ({len(_names)} worktree(s): {', '.join(_names)}); "
                "audit a worktree separately if it has its own setup.")
    if _capped[0]:
        add("INFO","scan-capped",
            f"Directory scan stopped at the {MAX_SCAN}-entry cap (or time budget) before covering the whole tree. "
            "Checks that may be incomplete: nested CLAUDE.md pairing and nested .claude/ detection. "
            "Root setup checks (rules, skills, agents, hooks, permissions, MCP) are complete. "
            "Re-run with --exclude <folder> for large asset/build folders to stay under the cap.")
    for cm in sorted(Path(d)/fn for d, _, fns in _entries for fn in fns if fn == "CLAUDE.md"):
        if cm.parent == root: continue
        if skip_parts & set(cm.relative_to(root).parts): continue
        if not cm.is_file():
            add("WARN","nested-claude-md-broken-symlink", f"{rel(cm)} is a broken symlink; skipped.")
            continue
        if cm.stat().st_size <= 200: continue
        if not (cm.parent/"AGENTS.md").exists(): nested.append(rel(cm))
    if nested:
        ex = ", ".join(nested[:3]) + ("…" if len(nested)>3 else "")
        add("WARN","nested-claude-md-unpaired",
            f"{len(nested)} nested CLAUDE.md file(s) have no sibling AGENTS.md ({ex}); Antigravity ignores them too.")
    nested_claude_dirs = [rel(Path(d)/".claude") for d, dns, _ in _entries if ".claude" in dns and Path(d) != root]
    if nested_claude_dirs:
        add("INFO","nested-claude-dirs",
            f"Nested .claude/ directories exist ({', '.join(nested_claude_dirs[:3])}); this audit checks the root setup — audit those packages separately.")
    if (root/".claude-plugin/marketplace.json").exists() or (root/"skills").is_dir() and list((root/"skills").glob("*/SKILL.md")) or (root/"plugins").is_dir() and list((root/"plugins").glob("*/skills/*/SKILL.md")):
        add("INFO","plugin-layout-repo",
            "This looks like a plugin/marketplace-layout repo; a project-migration audit may not be the right scope. Validate plugins with: agy plugin validate <dir> --strict")
    if (root/".mcp.json").exists():
        add("INFO" if (root/".agents/mcp_config.json").is_file() else "WARN","workspace-mcp-goes-global",
            ".mcp.json exists. If you open this project before /migrate-agent-settings, its MCP servers can land "
            "in a global plugin; decide whether they should be available everywhere before confirming.")
    return f

MANUAL = [
 "Workspace trust (Antigravity App): until every folder is trusted, Restricted Mode blocks repo mcp_config.json, hooks.json, custom agents, Python workflows, repo .gemini/config.json env vars and executable components of repo-bundled plugins. Rules, skills and Markdown workflows still load, and global/org-managed/built-in/installed-plugin equivalents stay active. One untrusted folder restricts the whole project. Cannot be verified from repo files.",
 "Imported plugin: if an MCP server declares ${VAR} variables, the migrated-settings plugin starts disabled until values are filled in and it is enabled; since agy 1.6.2 a plugin with hooks also stays off until you review its hooks in /plugin. Check in the App.",
 "Hook behaviour: trigger every migrated hook on purpose and confirm it fired; a broken user/workspace hook fails open (plugin-hook failure behaviour is undocumented). Presence of hooks.json is not proof. Locally contract-test hooks first: sample JSON payload on stdin, expect exit 0 + valid decision JSON on stdout.",
 "Permissions: test allow, ask and deny with harmless commands (never test deny with a destructive command). A broad Ask beats a more specific Allow.",
 "Rule budget: besides 24,000 bytes per file after include expansion, global + always_on rules share a 20,000-token aggregate budget; over it, largest files demote to pointers. Token count cannot be measured exactly here.",
]

def main():
    args, excludes = [], []
    it = iter(sys.argv[1:])
    for a in it:
        if a == "--exclude":
            pat = next(it, None)
            if pat is None:
                print("usage: audit.py [--exclude <pattern>]... <project-dir>"); return 2
            excludes.append(pat)
        elif a.startswith("--exclude="):
            excludes.append(a.split("=", 1)[1])
        else:
            args.append(a)
    if len(args) != 1:
        print("usage: audit.py [--exclude <pattern>]... <project-dir>"); return 2
    root = Path(args[0]).resolve()
    if not root.is_dir():
        print(f"not a directory: {root}"); return 2
    findings = audit(root, excludes)
    print(f"# Migration audit (read-only): {root.name}")
    print(f"Pack v{PACK_VERSION}; docs checked {CHECKED_DOCS}; validated against agy {CHECKED_AGY}.")
    warn = stale_warning()
    if warn:
        print(f"\nWARNING: {warn}")
    print()
    if not findings:
        print("No file-level findings. That is not 'migration done' — run the manual checks below.")
    for sev, code, msg in findings:
        print(f"- [{sev}] {code}: {redact(msg)}")
    print("\n## Manual checks (not verifiable from files)")
    for m in MANUAL: print(f"- {m}")
    return 1 if any(sev in ("BLOCKER","WARN") for sev,_,_ in findings) else 0

if __name__ == "__main__":
    sys.exit(main())
