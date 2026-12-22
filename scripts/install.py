#!/usr/bin/env python3
"""Install/uninstall the skill. Refuses to overwrite differing files.

Project mode:  install.py <project-dir>
  -> <project>/.agents/skills/claude-to-antigravity-audit/
Plugin mode:   install.py --plugin <output-dir>
  -> <output>/plugin.json + skills/claude-to-antigravity-audit/...
     (layout validated with `agy plugin validate --strict`; agy 1.6.2,
     renamed pack re-verified on agy 1.6.2)
Uninstall:     install.py --uninstall <project-dir>
  Removes only files whose hashes match the install manifest.
"""
import hashlib, json, shutil, sys
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent
NAME = "claude-to-antigravity-audit"
FILES = ["SKILL.md", "VERSION", "metadata.json", "LICENSE",
         "scripts/audit.py", "scripts/fix.py", "scripts/install.py"]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _safe_manifest_path(dest: Path, rel):
    """Install manifest is untrusted repo content. Only plain relative
    paths that resolve inside dest, with no symlink components, may be
    touched (mirrors fix.py's rollback check)."""
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute():
        return None
    parts = Path(rel).parts
    if not parts or any(part in ("..", ".") for part in parts):
        return None
    p = dest.joinpath(*parts)
    try:
        resolved = p.resolve()
        resolved.relative_to(dest.resolve())
    except Exception:
        return None
    if resolved == dest.resolve():
        return None
    cur = dest
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return None
    return p


def _load_manifest(manifest_path: Path):
    """Return the manifest's files dict, or None if malformed."""
    try:
        manifest = json.loads(manifest_path.read_text())
    except Exception:
        return None
    if not isinstance(manifest, dict):
        return None
    files = manifest.get("files", {})
    if not isinstance(files, dict):
        return None
    return files


def install(dest: Path, plugin=False, root=None):
    # Refuse symlinked path components between root and dest (issue 8)
    if root is not None:
        cur = root
        if cur.is_symlink():
            print(f"refused: {cur} is a symlink; pass the real path instead."); return 1
        try: parts = dest.relative_to(root).parts
        except Exception: parts = ()
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                print(f"refused: {cur} is a symlink; not writing through it."); return 1
    elif dest.is_symlink():
        print(f"refused: {dest} is a symlink"); return 1
    planned = {}
    for rel in FILES:
        planned[f"skills/{NAME}/{rel}" if plugin else rel] = PACK / rel
    if plugin:
        planned["plugin.json"] = None
    # Refuse unexpected pre-existing files (planted code, issue 7)
    if dest.is_dir():
        for f in dest.rglob("*"):
            if f.is_file() or f.is_symlink():
                rel = str(f.relative_to(dest))
                if rel not in planned and rel != ".install-manifest.json":
                    print(f"refused: unexpected file already in {dest}: {rel}. "
                          "Remove it or install at user level for untrusted repos.")
                    return 1
    manifest_path = dest / ".install-manifest.json"
    upgrading = False
    if manifest_path.exists():
        if manifest_path.is_symlink():
            print(f"refused: {manifest_path} is a symlink; not trusting it.")
            return 1
        old_files = _load_manifest(manifest_path)
        if old_files is None or any(
                _safe_manifest_path(dest, rel) is None
                or not isinstance(h, str)
                for rel, h in old_files.items()):
            print(f"refused: install manifest in {dest} is malformed or "
                  "points outside the skill folder; not trusting it.")
            return 1
        unmodified = all(_safe_manifest_path(dest, rel).is_file()
                         and sha(_safe_manifest_path(dest, rel)) == h
                         for rel, h in old_files.items())
        same_as_new = all(src is None or ((dest / rel).exists() and sha(dest / rel) == sha(src))
                          for rel, src in planned.items())
        if unmodified and same_as_new:
            print(f"Already installed (idempotent no-op): {dest}")
            return 0
        if unmodified and not same_as_new:
            upgrading = True
            old_v = (dest / ("skills/"+NAME+"/VERSION" if plugin else "VERSION"))
            print(f"Upgrading {old_v.read_text().strip() if old_v.exists() else 'older version'} "
                  f"-> {(PACK/'VERSION').read_text().strip()} in {dest}")
        elif not unmodified:
            print(f"refused: installed files in {dest} were modified; not overwriting.")
            return 1
    for rel, src in planned.items():
        dst = dest / rel
        if src is None and dst.exists() and not upgrading:
            print(f"refused: {dst} already exists; not overwriting."); return 1
        if dst.is_symlink():
            print(f"refused: {dst} is a symlink"); return 1
        if dst.exists() and src is not None and sha(dst) != sha(src) and not upgrading:
            print(f"refused: {dst} exists with different content; not overwriting.")
            return 1
    hashes = {}
    for rel, src in planned.items():
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src is None:
            version = (PACK / "VERSION").read_text().strip()
            dst.write_text(json.dumps({
                "name": NAME, "version": version,
                "description": "Audit a Claude Code project before or after migrating to Antigravity.",
            }, indent=2) + "\n")
        else:
            shutil.copy2(src, dst)
        hashes[rel] = sha(dst)
    dest.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps({"files": hashes}, indent=2))
    print(f"{'Upgraded' if upgrading else 'Installed'} to {dest}")
    if plugin:
        print(f"Validate: agy plugin validate {dest} --strict")
    return 0

def uninstall(dest: Path, root=None):
    # Refuse symlinked path components between the project root and dest,
    # so a planted .agents symlink cannot redirect deletions outside it.
    if root is not None:
        cur = root
        try:
            parts = dest.relative_to(root).parts
        except Exception:
            parts = ()
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                print(f"refused: {cur} is a symlink; nothing removed.")
                return 1
    manifest_path = dest / ".install-manifest.json"
    if not manifest_path.exists():
        print(f"refused: no install manifest in {dest}; nothing removed.")
        return 1
    if manifest_path.is_symlink():
        print(f"refused: {manifest_path} is a symlink; nothing removed.")
        return 1
    files = _load_manifest(manifest_path)
    if files is None:
        print(f"refused: install manifest in {dest} is malformed; "
              "nothing removed.")
        return 1
    problems = []
    for rel, h in files.items():
        p = _safe_manifest_path(dest, rel)
        if p is None:
            problems.append(f"{rel!r}: path escapes skill folder or is "
                            "unsafe; not deleted.")
            continue
        if not p.exists():
            continue
        if not p.is_file() or not isinstance(h, str) or sha(p) != h:
            problems.append(f"{rel}: modified since install; kept.")
            continue
        p.unlink()
    if not problems:
        manifest_path.unlink()
        # prune now-empty dirs up to dest (never through symlinks)
        for d in sorted(dest.rglob("*"), reverse=True):
            if d.is_dir() and not d.is_symlink() and not any(d.iterdir()):
                d.rmdir()
        if dest.is_dir() and not dest.is_symlink() and not any(dest.iterdir()):
            dest.rmdir()
    for p in problems:
        print(f"- {p}")
    print("Uninstalled." if not problems else "Partial uninstall; modified files kept.")
    return 1 if problems else 0


def main(argv):
    args = argv[1:]
    if len(args) == 1 and not args[0].startswith("--"):
        root = Path(args[0]).absolute()
        if not root.is_dir():
            print(f"refused: {root} does not exist; check the path (not creating it)."); return 1
        return install(root / ".agents/skills" / NAME, root=root)
    if len(args) == 2 and args[0] == "--plugin":
        root = Path(args[1]).absolute(); return install(root, plugin=True, root=root.parent)
    if len(args) == 2 and args[0] == "--uninstall":
        root = Path(args[1]).resolve()
        return uninstall(root / ".agents/skills" / NAME, root=root)
    if len(args) == 2 and args[0] == "--uninstall-plugin":
        return uninstall(Path(args[1]).resolve())
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
