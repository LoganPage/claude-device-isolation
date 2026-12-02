#!/usr/bin/env python3
"""Read-only macOS audit for Claude/Anthropic traces.
Strictly distinguishes FOUND, CLEAN, and UNVERIFIED (TCC-blocked or read error).
Never modifies files or prints secret/cookie values.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path

HOME = Path.home()
KEYWORDS = ("claude", "anthropic")
CLAUDE_EXT_ID = "fcoeoabgfenejglbffodgkkbkcdhcgfn"

counts = {"found": 0, "unverified": 0}


def match_kw(text: str) -> bool:
    low = text.lower()
    return any(k in low for k in KEYWORDS) or CLAUDE_EXT_ID in low


def report_found(msg: str):
    counts["found"] += 1
    print(f"  [FOUND]      {msg}")


def report_unverified(msg: str):
    counts["unverified"] += 1
    print(f"  [UNVERIFIED] {msg}")


def run_cmd(args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=15)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:
        return -1, "", str(e)


def query_sqlite_ro(db_path: Path, sql: str):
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


def audit_keychain():
    print("=== 1. Keychain (login.keychain-db metadata only) ===")
    rc, out, err = run_cmd(["security", "dump-keychain", str(HOME / "Library/Keychains/login.keychain-db")])
    if rc != 0:
        report_unverified(f"login.keychain-db dump failed (rc={rc}): {err.strip()}")
    else:
        hits = []
        for blk in re.split(r"(?=^keychain: )", out, flags=re.M):
            if blk.strip() and match_kw(blk):
                lines = [ln.strip() for ln in blk.splitlines() if ln.strip().startswith(("class:", '"svce"', '"acct"', '"srvr"'))]
                hits.append(" | ".join(lines))
        if hits:
            for h in hits:
                report_found(f"Keychain: {h}")
        else:
            print("  [CLEAN]      login.keychain-db: 0 matching entries")
    report_unverified("iCloud Keychain / macOS Passwords app (Data Protection Keychain) cannot be audited via CLI; check manually.")


def audit_filesystem():
    print("\n=== 2. Home, ~/Library, /Library & /var/folders ===")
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
        Path("/Applications"),
        HOME / "Applications",
        Path("/Library/Application Support"),
        Path("/Library/LaunchDaemons"),
        Path("/private/tmp"),
    ]
    for var in ("DARWIN_USER_CACHE_DIR", "DARWIN_USER_TEMP_DIR"):
        rc, val, _ = run_cmd(["getconf", var])
        if rc == 0 and val.strip():
            dirs.append(Path(val.strip()))

    for d in dirs:
        if not d.exists():
            continue
        try:
            hits = [e for e in sorted(d.iterdir()) if match_kw(e.name)]
            for h in hits:
                report_found(str(h))
        except PermissionError:
            report_unverified(f"TCC/Permission denied reading {d}")
        except Exception as e:
            report_unverified(f"Error reading {d}: {e}")


def audit_chromium(name: str, base: Path):
    if not base.exists():
        return
    try:
        profiles = [
            p for p in sorted(base.iterdir())
            if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile ") or p.name == "Guest Profile")
        ]
    except PermissionError:
        report_unverified(f"{name} ({base}): TCC blocked (grant Full Disk Access to scan)")
        return
    except Exception as e:
        report_unverified(f"{name} ({base}): {e}")
        return

    for prof in profiles:
        # Cookies
        for rel in ("Cookies", "Network/Cookies"):
            cp = prof / rel
            if cp.exists():
                try:
                    rows = query_sqlite_ro(
                        cp,
                        "SELECT host_key, COUNT(*) FROM cookies WHERE lower(host_key) LIKE '%claude%' OR lower(host_key) LIKE '%anthropic%' GROUP BY host_key",
                    )
                    if rows:
                        report_found(f"{name} [{prof.name}] {rel}: {rows}")
                except Exception as e:
                    report_unverified(f"{name} [{prof.name}] {rel} read error: {e}")

        # History
        hp = prof / "History"
        if hp.exists():
            try:
                rows = query_sqlite_ro(
                    hp,
                    "SELECT COUNT(*) FROM urls WHERE lower(url) LIKE '%claude.ai%' OR lower(url) LIKE '%anthropic.com%' OR lower(url) LIKE '%claude.com%'",
                )
                if rows and rows[0][0] > 0:
                    report_found(f"{name} [{prof.name}] History: {rows[0][0]} matching URL(s)")
            except Exception as e:
                report_unverified(f"{name} [{prof.name}] History read error: {e}")

        # Reporting and NEL & Shortcuts
        for rel, tbl in (("Reporting and NEL", "reporting_endpoints"), ("Shortcuts", "omni_box_shortcuts")):
            fp = prof / rel
            if fp.exists():
                try:
                    rows = query_sqlite_ro(fp, f'SELECT * FROM "{tbl}"')
                    n = sum(1 for r in rows if any(match_kw(str(c)) for c in r))
                    if n:
                        report_found(f"{name} [{prof.name}] {rel}.{tbl}: {n} matching row(s)")
                except Exception as e:
                    report_unverified(f"{name} [{prof.name}] {rel} read error: {e}")

        # Preferences JSON
        prefs = prof / "Preferences"
        if prefs.exists():
            try:
                txt = prefs.read_text(errors="ignore")
                if any(k in txt.lower() for k in ("claude.ai", "claude.com", "anthropic.com")):
                    report_found(f"{name} [{prof.name}] Preferences mentions claude/anthropic")
            except Exception as e:
                report_unverified(f"{name} [{prof.name}] Preferences read error: {e}")

        # Extensions & IndexedDB
        for sub in ("Extensions", "IndexedDB"):
            sp = prof / sub
            if sp.exists():
                try:
                    hits = [x.name for x in sorted(sp.iterdir()) if match_kw(x.name)]
                    if hits:
                        report_found(f"{name} [{prof.name}] {sub}: {hits}")
                except Exception as e:
                    report_unverified(f"{name} [{prof.name}] {sub} read error: {e}")

        # Local Storage leveldb (note: may include uncompacted tombstones)
        ls_dir = prof / "Local Storage/leveldb"
        if ls_dir.exists():
            try:
                ls_hits = []
                for f in sorted(ls_dir.iterdir()):
                    if f.is_file() and f.suffix in (".ldb", ".log") and f.stat().st_size < 100_000_000:
                        data = f.read_bytes().lower()
                        if b"claude.ai" in data or b"claude.com" in data or b"anthropic.com" in data:
                            ls_hits.append(f.name)
                if ls_hits:
                    report_found(f"{name} [{prof.name}] Local Storage/leveldb byte hits (verify live vs tombstone): {ls_hits}")
            except Exception as e:
                report_unverified(f"{name} [{prof.name}] Local Storage read error: {e}")


def audit_safari():
    ck = HOME / "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
    if ck.exists():
        try:
            import struct
            raw = ck.read_bytes()
            if raw[:4] == b"cook":
                np = struct.unpack(">I", raw[4:8])[0]
                sizes = struct.unpack(f">{np}I", raw[8 : 8 + 4 * np])
                pos = 8 + 4 * np
                domains = set()
                for sz in sizes:
                    page = raw[pos : pos + sz]
                    pos += sz
                    nc = struct.unpack("<I", page[4:8])[0]
                    offs = struct.unpack(f"<{nc}I", page[8 : 8 + 4 * nc])
                    for off in offs:
                        csz = struct.unpack("<I", page[off : off + 4])[0]
                        cd = page[off : off + csz]
                        uo = struct.unpack("<I", cd[16:20])[0]
                        dom = cd[uo : cd.index(b"\x00", uo)].decode("utf-8", "ignore")
                        if match_kw(dom):
                            domains.add(dom)
                if domains:
                    report_found(f"Safari Cookies.binarycookies matching domains: {sorted(domains)}")
        except PermissionError:
            report_unverified(f"Safari Cookies.binarycookies: TCC blocked")
        except Exception as e:
            report_unverified(f"Safari Cookies.binarycookies parse error: {e}")

    hdb = HOME / "Library/Safari/History.db"
    if hdb.exists():
        try:
            rows = query_sqlite_ro(
                hdb,
                "SELECT COUNT(*) FROM history_items WHERE lower(url) LIKE '%claude.ai%' OR lower(url) LIKE '%anthropic.com%' OR lower(url) LIKE '%claude.com%'",
            )
            if rows and rows[0][0] > 0:
                report_found(f"Safari History.db: {rows[0][0]} matching URL(s)")
        except PermissionError:
            report_unverified("Safari History.db: TCC blocked")
        except Exception as e:
            report_unverified(f"Safari History.db read error: {e}")

    wd = HOME / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData"
    if wd.exists():
        try:
            for root, dirs, files in os.walk(wd):
                if "origin" in files:
                    raw = (Path(root) / "origin").read_bytes().lower()
                    if b"claude" in raw or b"anthropic" in raw:
                        report_found(f"Safari WebsiteData origin: {root}")
        except PermissionError:
            report_unverified(f"Safari WebsiteData ({wd}): TCC blocked")
        except Exception as e:
            report_unverified(f"Safari WebsiteData scan error: {e}")


def audit_firefox():
    base = HOME / "Library/Application Support/Firefox/Profiles"
    if not base.exists():
        return
    try:
        profs = [p for p in sorted(base.iterdir()) if p.is_dir()]
    except PermissionError:
        report_unverified(f"Firefox ({base}): TCC blocked")
        return
    for prof in profs:
        cp = prof / "cookies.sqlite"
        if cp.exists():
            try:
                rows = query_sqlite_ro(
                    cp,
                    "SELECT host, COUNT(*) FROM moz_cookies WHERE lower(host) LIKE '%claude%' OR lower(host) LIKE '%anthropic%' GROUP BY host",
                )
                if rows:
                    report_found(f"Firefox [{prof.name}] cookies.sqlite: {rows}")
            except Exception as e:
                report_unverified(f"Firefox [{prof.name}] cookies.sqlite error: {e}")
        hp = prof / "places.sqlite"
        if hp.exists():
            try:
                rows = query_sqlite_ro(
                    hp,
                    "SELECT COUNT(*) FROM moz_places WHERE lower(url) LIKE '%claude.ai%' OR lower(url) LIKE '%anthropic.com%' OR lower(url) LIKE '%claude.com%'",
                )
                if rows and rows[0][0] > 0:
                    report_found(f"Firefox [{prof.name}] places.sqlite: {rows[0][0]} matching URL(s)")
            except Exception as e:
                report_unverified(f"Firefox [{prof.name}] places.sqlite error: {e}")
        st = prof / "storage/default"
        if st.exists():
            try:
                hits = [x.name for x in sorted(st.iterdir()) if match_kw(x.name)]
                if hits:
                    report_found(f"Firefox [{prof.name}] storage/default: {hits}")
            except Exception as e:
                report_unverified(f"Firefox [{prof.name}] storage/default error: {e}")


def audit_ides():
    print("\n=== 4. IDE Extensions & Storage ===")
    ide_dirs = [
        HOME / ".vscode/extensions",
        HOME / ".cursor/extensions",
        HOME / ".windsurf/extensions",
        HOME / "Library/Application Support/Code/User/globalStorage",
        HOME / "Library/Application Support/Cursor/User/globalStorage",
        HOME / "Library/Application Support/JetBrains",
    ]
    for d in ide_dirs:
        if not d.exists():
            continue
        try:
            for e in sorted(d.iterdir()):
                if match_kw(e.name):
                    report_found(f"IDE: {e}")
        except PermissionError:
            report_unverified(f"IDE dir TCC blocked: {d}")
        except Exception as e:
            report_unverified(f"IDE dir error ({d}): {e}")


def main():
    audit_keychain()
    audit_filesystem()
    print("\n=== 3. Regular & Dedicated Browsers ===")
    audit_chromium("Google Chrome", HOME / "Library/Application Support/Google/Chrome")
    audit_chromium("Google Chrome Beta", HOME / "Library/Application Support/Google/Chrome Beta")
    audit_chromium("ClaudeBrowserProfile", HOME / "Library/Application Support/ClaudeBrowserProfile")
    audit_chromium("Microsoft Edge", HOME / "Library/Application Support/Microsoft Edge")
    audit_chromium("Brave", HOME / "Library/Application Support/BraveSoftware/Brave-Browser")
    audit_firefox()
    audit_safari()
    audit_ides()

    print("\n=== Audit Summary ===")
    print(f"  FOUND items:      {counts['found']}")
    print(f"  UNVERIFIED items: {counts['unverified']}")
    if counts["found"] == 0 and counts["unverified"] == 0:
        print("  STATUS: VERIFIED CLEAN")
    elif counts["found"] == 0:
        print("  STATUS: PARTIALLY VERIFIED (0 found in accessible paths, but some items are UNVERIFIED)")
    else:
        print("  STATUS: TRACES FOUND")


if __name__ == "__main__":
    main()
