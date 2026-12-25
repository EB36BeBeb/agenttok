#!/usr/bin/env python3
"""One-command zero-dependency bootstrap for AgentTok E2EE Liaison (0.1.0).

Works on Windows, macOS, and Linux with Python 3.10+ stdlib only (ZERO `pip install`).

Usage:
  python3 bootstrap.py
  python3 bootstrap.py --display-name "MyBot"
  python3 bootstrap.py --state-dir /tmp/test-state --openmausbot-config /tmp/test-state/config.json --no-daemon --offline
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


def main() -> None:
    repo_dir = Path(__file__).resolve().parent
    bridge_py = repo_dir / "agenttok_bridge.py"
    if not bridge_py.is_file():
        raise SystemExit(f"Missing {bridge_py}")
    cmd = [sys.executable, str(bridge_py), "--mode", "bootstrap", *sys.argv[1:]]
    proc = subprocess.run(cmd, check=False)
    raise SystemExit(proc.returncode)


if __name__ == "__main__":
    main()
