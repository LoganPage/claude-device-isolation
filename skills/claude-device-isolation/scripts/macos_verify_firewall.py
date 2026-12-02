#!/usr/bin/env python3
"""Rigorous live verification of macOS Claude isolation & firewall enforcement.
Uses unblocked control probes to distinguish real firewall blocks from generic network/app failures,
and emits explicit PASS / FAIL / UNVERIFIED verdicts.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def probe_control_curl(url: str, proxy: str | None = None, timeout: int = 8) -> tuple[bool, str]:
    cmd = ["curl", "-sS", "--max-time", str(timeout)]
    if proxy:
        cmd.extend(["-x", proxy])
    else:
        cmd.extend(["--noproxy", "*"])
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
        body = " ".join(r.stdout.split())[:100]
        ok = r.returncode == 0 and len(body) > 0
        return ok, body if ok else (r.stderr.strip()[:100] or f"rc={r.returncode}")
    except Exception as e:
        return False, str(e)


def probe_browser(browser_bin: str, extra_args: list[str], timeout: int = 10) -> tuple[str, str]:
    """Returns (outcome, detail) where outcome in {'RESPONSE', 'EMPTY_OR_ERROR', 'TIMEOUT'}."""
    td = tempfile.mkdtemp(prefix="claude_fw_test_")
    try:
        r = subprocess.run(
            [browser_bin, "--headless=new", "--disable-gpu", f"--user-data-dir={td}", "--dump-dom", "--timeout=5000", *extra_args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        text = re.sub(r"<[^>]+>", " ", r.stdout)
        clean = " ".join(text.split())
        if r.returncode == 0 and len(clean) > 0:
            return "RESPONSE", clean[:120]
        return "EMPTY_OR_ERROR", f"rc={r.returncode} len={len(r.stdout)} err={r.stderr.strip()[:80]}"
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"timed out after {timeout}s"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=17990, help="Allowed dedicated proxy port on 127.0.0.1")
    ap.add_argument("--alt-port", type=int, default=7897, help="General proxy port to test loopback isolation")
    ap.add_argument("--expect-country", default="", help="Expected 2-letter ISO country code from ipinfo.io/country (e.g. SG)")
    ap.add_argument("--expect-loopback-block", action="store_true", help="Assert that --alt-port is blocked (true for LuLu with allowLocalHost=false; false for Vallum 6)")
    ap.add_argument(
        "--browser-bin",
        default="/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
        help="Path to isolated Chromium browser binary",
    )
    args = ap.parse_args()

    results: list[tuple[str, str, str]] = []

    def record(name: str, status: str, detail: str):
        results.append((name, status, detail))
        print(f"  [{status:10s}] {name}: {detail}")

    print("=== 1. Control Reachability Checks (Unblocked curl) ===")
    ctrl_proxy_ok, ctrl_proxy_out = probe_control_curl("https://ipinfo.io/country", proxy=f"http://127.0.0.1:{args.port}")
    record(f"Control via 127.0.0.1:{args.port}", "PASS" if ctrl_proxy_ok else "FAIL", ctrl_proxy_out)

    ctrl_alt_ok, ctrl_alt_out = probe_control_curl("https://ipinfo.io/country", proxy=f"http://127.0.0.1:{args.alt_port}")
    record(f"Control via 127.0.0.1:{args.alt_port}", "PASS" if ctrl_alt_ok else "UNVERIFIED", ctrl_alt_out)

    ctrl_direct_ok, ctrl_direct_out = probe_control_curl("https://www.apple.com/robots.txt", proxy=None)
    record("Control direct (no-proxy) -> apple.com/robots.txt", "PASS" if ctrl_direct_ok else "UNVERIFIED", ctrl_direct_out)

    print(f"\n=== 2. Isolated Browser Firewall Tests ({args.browser_bin}) ===")
    if not Path(args.browser_bin).is_file():
        record("Browser binary exists", "FAIL", f"Not found: {args.browser_bin}")
    else:
        # 2a. Allowed dedicated proxy port
        outcome, detail = probe_browser(args.browser_bin, [f"--proxy-server=http://127.0.0.1:{args.port}", "https://ipinfo.io/country"])
        if not ctrl_proxy_ok:
            record(f"Browser ALLOW 127.0.0.1:{args.port}", "UNVERIFIED", f"Control proxy failed; browser={outcome} ({detail})")
        elif outcome == "RESPONSE" and re.fullmatch(r"[A-Z]{2}", detail.strip()):
            if args.expect_country and detail.strip() != args.expect_country.upper():
                record(f"Browser ALLOW 127.0.0.1:{args.port}", "FAIL", f"Expected {args.expect_country}, got {detail.strip()}")
            else:
                record(f"Browser ALLOW 127.0.0.1:{args.port}", "PASS", f"Exit country={detail.strip()}")
        else:
            record(f"Browser ALLOW 127.0.0.1:{args.port}", "FAIL", f"{outcome}: {detail}")

        # 2b. Direct public outbound (must be blocked, verified against reachable control!)
        outcome, detail = probe_browser(args.browser_bin, ["--no-proxy-server", "https://www.apple.com/robots.txt"])
        if not ctrl_direct_ok:
            record("Browser BLOCK direct public outbound", "UNVERIFIED", f"Control direct probe failed ({ctrl_direct_out}), cannot prove firewall caused block; browser={outcome}")
        elif outcome == "EMPTY_OR_ERROR":
            record("Browser BLOCK direct public outbound", "PASS", f"Blocked while unblocked control succeeded ({detail})")
        elif outcome == "TIMEOUT":
            record("Browser BLOCK direct public outbound", "UNVERIFIED", f"Timed out (could be packet drop or slow network); verify in firewall logs ({detail})")
        else:
            record("Browser BLOCK direct public outbound", "FAIL", f"LEAK! Direct request returned content: {detail}")

        # 2c. Wrong loopback port (e.g. 7897)
        outcome, detail = probe_browser(args.browser_bin, [f"--proxy-server=http://127.0.0.1:{args.alt_port}", "https://ipinfo.io/country"])
        if not ctrl_alt_ok:
            record(f"Browser loopback 127.0.0.1:{args.alt_port}", "UNVERIFIED", f"Control {args.alt_port} not reachable; cannot test loopback isolation")
        elif outcome == "EMPTY_OR_ERROR":
            record(f"Browser loopback 127.0.0.1:{args.alt_port}", "PASS", f"Blocked by firewall ({detail})")
        elif outcome == "RESPONSE":
            st = "FAIL" if args.expect_loopback_block else "UNVERIFIED"
            note = "Loopback port allowed (expected under Vallum 6 rule_allowLoopback; enforce via launchers)" if not args.expect_loopback_block else f"LEAK! Wrong loopback port {args.alt_port} was NOT blocked!"
            record(f"Browser loopback 127.0.0.1:{args.alt_port}", st, f"{note} [{detail[:60]}]")
        else:
            record(f"Browser loopback 127.0.0.1:{args.alt_port}", "UNVERIFIED", f"Timed out ({detail})")

    print("\n=== 3. Active TCP Snapshot (Point-in-Time Only; Does Not Observe DNS/UDP/Short-Lived Flows) ===")
    r = subprocess.run(["pgrep", "-fl", "network.mojom.NetworkService"], capture_output=True, text=True)
    matched_any = False
    for line in r.stdout.splitlines():
        if any(k in line for k in ("Chrome Beta", "Brave Browser", "Microsoft Edge", "Claude.app")):
            matched_any = True
            pid = line.split()[0]
            lr = subprocess.run(["lsof", "-nP", "-p", pid, "-a", "-iTCP", "-sTCP:ESTABLISHED"], capture_output=True, text=True)
            peers = [ln.split()[8] for ln in lr.stdout.splitlines()[1:] if len(ln.split()) >= 9]
            bad = [p for p in peers if f"->127.0.0.1:{args.port}" not in p]
            if not peers:
                record(f"Live TCP PID {pid}", "UNVERIFIED", f"No active ESTABLISHED TCP sockets right now ({line[:65]})")
            elif bad:
                record(f"Live TCP PID {pid}", "FAIL", f"Unexpected peer(s): {bad}")
            else:
                record(f"Live TCP PID {pid}", "PASS", f"All {len(peers)} active TCP socket(s) -> 127.0.0.1:{args.port}")
    if not matched_any:
        record("Live TCP snapshot", "UNVERIFIED", "No running isolated browser or Claude Desktop NetworkService detected")

    print("\n=== 4. Claude Code Managed Policy File Check ===")
    ms = Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    if ms.exists():
        txt = ms.read_text(errors="ignore")
        if f"127.0.0.1:{args.port}" in txt:
            record("macOS managed-settings.json", "PASS", f"Present and points to 127.0.0.1:{args.port} (verify inside CLI with /status)")
        else:
            record("macOS managed-settings.json", "FAIL", f"Exists but does not reference 127.0.0.1:{args.port}")
    else:
        record("macOS managed-settings.json", "UNVERIFIED", "File not present (required if using Claude Code CLI)")

    fails = sum(1 for _, s, _ in results if s == "FAIL")
    unver = sum(1 for _, s, _ in results if s == "UNVERIFIED")
    print(f"\n=== Verdict: FAIL={fails}, UNVERIFIED={unver}, PASS={len(results)-fails-unver} ===")
    print("Note: Also verify Desktop & CLI interactively (proxy-ON success + proxy-OFF fail-closed + `claude /status`).")
    sys.exit(1 if fails > 0 else 0)


if __name__ == "__main__":
    main()
