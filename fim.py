#!/usr/bin/env python3
"""File Integrity Monitor - record a signed baseline of important files, then report every change.

  FIM_KEY=secret python3 fim.py baseline /etc /var/www --output baseline.json
  FIM_KEY=secret python3 fim.py check baseline.json
"""
import argparse
import hashlib
import hmac
import json
import os
import stat
import sys
from fnmatch import fnmatch
from pathlib import Path


def snapshot(roots, exclude=()):
    files, unreadable = {}, []
    for root in map(Path, roots):
        root = root.absolute()
        for path in [root] if root.is_file() else sorted(root.rglob("*")):
            name = str(path)
            if any(fnmatch(name, pattern) for pattern in exclude):
                continue
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    digest = "link:" + os.readlink(path)
                elif stat.S_ISREG(info.st_mode):
                    with open(path, "rb") as f:
                        digest = hashlib.file_digest(f, "sha256").hexdigest()
                else:
                    continue
                files[name] = {"hash": digest, "mode": oct(stat.S_IMODE(info.st_mode)), "owner": f"{info.st_uid}:{info.st_gid}"}
            except OSError:
                unreadable.append(name)
    return files, unreadable


def sign(data, key):
    return hmac.new(key.encode(), json.dumps(data, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def compare(old, new):
    out = [("ADDED", f) for f in new.keys() - old.keys()] + [("DELETED", f) for f in old.keys() - new.keys()]
    for f in old.keys() & new.keys():
        if old[f]["hash"] != new[f]["hash"]:
            out.append(("MODIFIED", f))
        for field in ("mode", "owner"):
            if old[f][field] != new[f][field]:
                out.append((f"{field.upper()} {old[f][field]} -> {new[f][field]}", f))
    return sorted(out, key=lambda x: (x[1], x[0]))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("paths", nargs="+")
    b.add_argument("--output", default="baseline.json")
    b.add_argument("--exclude", action="append", default=[], metavar="PATTERN", help="for example '*.log' (repeatable)")
    c = sub.add_parser("check")
    c.add_argument("baseline")
    a = p.parse_args()
    key = os.environ.get("FIM_KEY")
    if not key:
        p.error("set the FIM_KEY environment variable: it signs the baseline")
    if a.command == "baseline":
        missing = [x for x in a.paths if not Path(x).exists()]
        if missing:
            p.error(f"not found: {', '.join(missing)}")
        files, unreadable = snapshot(a.paths, a.exclude)
        data = {"roots": [str(Path(x).absolute()) for x in a.paths], "exclude": a.exclude, "files": files}
        Path(a.output).write_text(json.dumps({"data": data, "signature": sign(data, key)}, indent=1))
        print(f"Saved {len(files)} files to {a.output}")
        changes = []
    else:
        saved = json.loads(Path(a.baseline).read_text())
        if not hmac.compare_digest(saved["signature"], sign(saved["data"], key)):
            print("[CRITICAL] baseline signature is wrong: the baseline was changed or the key is different")
            sys.exit(2)
        files, unreadable = snapshot(saved["data"]["roots"], saved["data"]["exclude"])
        changes = compare(saved["data"]["files"], files)
        for change, name in changes:
            print(f"[{change}] {name}")
        print(f"{len(changes)} change(s)")
    for name in unreadable:
        print(f"[WARN] could not read {name}", file=sys.stderr)
    sys.exit(1 if changes else 0)


if __name__ == "__main__":
    main()
