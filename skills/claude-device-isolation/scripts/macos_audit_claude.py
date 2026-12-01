#!/usr/bin/env python3
"""Read-only macOS audit for Claude/Anthropic traces (never modifies files or prints secrets)."""
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path

HOME = Path.home()
KEYWORDS = ("claude", "anthropic")


def match_kw(text: str) -> bool:
    low = text.lower()
    return any(k in low for k in KEYWORDS)


def run_cmd(args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=15)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:
        return -1, "", str(e)


def list_matching(base: Path):
    if not base.exists():
        return []
    try:
        return [e for e in sorted(base.iterdir()) if match_kw(e.name)]
    except PermissionError:
        print(f"  [TCC BLOCKED] {base}")
        return []


def query_sqlite_ro(db_path: Path, sql: str):
    if not db_path.exists():
        return None
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / db_path.name
        shutil.copy2(db_path, tmp)
        for s in ("-wal", "-shm", "-journal"):
            side = Path(str(db_path) + s)
            if side.exists():
                shutil.copy2(side, Path(str(tmp) + s))
        con = sqlite3.connect(str(tmp))
        try:
            return con.execute(sql).fetchall()
        finally:
            con.close()


def main():
    print("=== 1. Keychain (login.keychain-db metadata only) ===")
    rc, out, err = run_cmd(["security", "dump-keychain", str(HOME / "Library/Keychains/login.keychain-db")])
    if rc == 0:
        hits = []
        for blk in re.split(r"(?=^keychain: )", out, flags=re.M):
            if blk.strip() and match_kw(blk):
                lines = [ln.strip() for ln in blk.splitlines() if ln.strip().startswith(("class:", '"svce"', '"acct"', '"srvr"'))]
                hits.append(" | ".join(lines))
        print(f"  Matches: {len(hits)}")
        for h in hits:
            print("   ", h)
    else:
        print(f"  [ERR] {err.strip()}")

    print("\n=== 2. Home, ~/Library & /var/folders ===")
    dirs = [
        HOME,
        HOME / ".local/bin",
        HOME / ".local/share",
        HOME / ".local/state",
        HOME / ".cache",
        HOME / "Library/Application Support",
        HOME / "Library/Caches",
        HOME / "Library/HTTPStorages",
        HOME / "Library/Preferences",
        HOME / "Library/Saved Application State",
        HOME / "Library/Logs",
        HOME / "Library/LaunchAgents",
        HOME / "Library/Application Support/CrashReporter",
        HOME / "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments",
        Path("/Library/Application Support"),
        Path("/Library/LaunchDaemons"),
        Path("/private/tmp"),
    ]
    for var in ("DARWIN_USER_CACHE_DIR", "DARWIN_USER_TEMP_DIR"):
        rc, val, _ = run_cmd(["getconf", var])
        if rc == 0 and val.strip():
            dirs.append(Path(val.strip()))

    for d in dirs:
        hits = list_matching(d)
        if hits:
            print(f"[{d}]")
            for h in hits:
                print(f"  - {h}")

    print("\n=== 3. Regular Browsers (Cookies & History Summary) ===")
    for name, base in [
        ("Google Chrome", HOME / "Library/Application Support/Google/Chrome"),
        ("Microsoft Edge", HOME / "Library/Application Support/Microsoft Edge"),
    ]:
        if not base.exists():
            continue
        try:
            profiles = [p for p in sorted(base.iterdir()) if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))]
        except PermissionError:
            print(f"  [{name}] TCC BLOCKED (grant Full Disk Access to scan)")
            continue
        for prof in profiles:
            for rel in ("Cookies", "Network/Cookies"):
                cp = prof / rel
                if cp.exists():
                    try:
                        rows = query_sqlite_ro(cp, "SELECT host_key, COUNT(*) FROM cookies WHERE lower(host_key) LIKE '%claude%' OR lower(host_key) LIKE '%anthropic%' GROUP BY host_key")
                        if rows:
                            print(f"  [{name} {prof.name} {rel}] {rows}")
                    except Exception:
                        pass

    ck = HOME / "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
    if ck.exists():
        try:
            raw = ck.read_bytes().lower()
            print(f"  [Safari Cookies.binarycookies] size={len(raw)}B, claude={b'claude' in raw}, anthropic={b'anthropic' in raw}")
        except PermissionError:
            print("  [Safari Cookies.binarycookies] TCC BLOCKED")

    hdb = HOME / "Library/Safari/History.db"
    if hdb.exists():
        try:
            rows = query_sqlite_ro(hdb, "SELECT COUNT(*) FROM history_items WHERE lower(url) LIKE '%claude.ai%' OR lower(url) LIKE '%anthropic.com%'")
            if rows and rows[0][0] > 0:
                print(f"  [Safari History.db] {rows[0][0]} matching URLs")
        except PermissionError:
            print("  [Safari History.db] TCC BLOCKED")


if __name__ == "__main__":
    main()
