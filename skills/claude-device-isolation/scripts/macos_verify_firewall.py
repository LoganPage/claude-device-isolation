#!/usr/bin/env python3
"""3-way live verification of macOS Claude isolation & Vallum firewall enforcement."""
import argparse
import shutil
import subprocess
import tempfile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=17990, help="Allowed dedicated proxy port on 127.0.0.1")
    ap.add_argument("--alt-port", type=int, default=7897, help="General proxy port to check")
    ap.add_argument(
        "--browser-bin",
        default="/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
        help="Path to isolated Chromium browser binary (Chrome Beta, Brave, or Edge)",
    )
    args = ap.parse_args()

    cb = args.browser_bin
    tests = [
        (f"ALLOW  127.0.0.1:{args.port} -> ipinfo.io/country", [f"--proxy-server=http://127.0.0.1:{args.port}", "https://ipinfo.io/country"]),
        (f"CHECK  127.0.0.1:{args.alt_port} -> ipinfo.io/country", [f"--proxy-server=http://127.0.0.1:{args.alt_port}", "https://ipinfo.io/country"]),
        ("BLOCK  direct no-proxy -> 1.1.1.1/cdn-cgi/trace", ["--no-proxy-server", "https://1.1.1.1/cdn-cgi/trace"]),
        ("BLOCK  direct no-proxy -> apple.com/robots.txt", ["--no-proxy-server", "https://www.apple.com/robots.txt"]),
    ]

    print("=== 1. Headless Google Chrome Beta Enforcement Tests ===")
    for name, extra in tests:
        td = tempfile.mkdtemp(prefix="claude_fw_test_")
        try:
            r = subprocess.run(
                [cb, "--headless=new", "--disable-gpu", f"--user-data-dir={td}", "--dump-dom", "--timeout=5000", *extra],
                capture_output=True,
                text=True,
                timeout=10,
            )
            body = " ".join(r.stdout.split())[:100]
            print(f"  [{name}] rc={r.returncode} len={len(r.stdout)} out={body!r}")
        except subprocess.TimeoutExpired:
            print(f"  [{name}] TIMEOUT (blocked/dropped)")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    print("\n=== 2. Active NetworkService TCP Connections (Chrome Beta & Claude) ===")
    r = subprocess.run(["pgrep", "-fl", "network.mojom.NetworkService"], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        if any(k in line for k in ("Chrome Beta", "Brave Browser", "Microsoft Edge", "Claude.app")):
            pid = line.split()[0]
            print(f"  PID {pid}: {line[:90]}")
            lr = subprocess.run(["lsof", "-nP", "-p", pid, "-a", "-iTCP", "-sTCP:ESTABLISHED"], capture_output=True, text=True)
            for ln in lr.stdout.splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 9:
                    print(f"    {parts[8]}")


if __name__ == "__main__":
    main()
