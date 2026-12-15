"""One-command local quality gate for SkillWall (zero server).

Stages:
  1. compile  - py_compile every app/core/skills/scripts module (syntax)
  2. test     - pytest unit suite (pure in-memory, no server required)
  3. smoke    - (opt-in) boot scripts/dev_local.py and run the 23-point
                HTTP acceptance, then tear the server down

Usage:
    python scripts/dev_check.py            # compile + unit tests
    python scripts/dev_check.py --smoke    # also run the 23-point acceptance
"""
from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sh(args: list[str], **kwargs: object) -> int:
    print(f"\n$ {' '.join(args)}")
    return subprocess.run(args, cwd=ROOT, **kwargs).returncode


def stage_compile() -> int:
    code = (
        "import pathlib,py_compile;"
        "files=[*pathlib.Path('app').glob('*.py'),*pathlib.Path('app/core').glob('*.py'),"
        "*pathlib.Path('app/skills').glob('*.py'),*pathlib.Path('scripts').glob('*.py')];"
        "[py_compile.compile(str(f),doraise=True) for f in files];"
        "print('compile OK:',len(files),'files')"
    )
    return sh([sys.executable, "-c", code])


def stage_test() -> int:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return sh([sys.executable, "-m", "pytest", "-q", "--durations=10"], env=env)


def stage_smoke() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    base_url = f"http://127.0.0.1:{port}"
    env = {**os.environ, "PORT": str(port), "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.Popen([sys.executable, "scripts/dev_local.py"], cwd=ROOT, env=env)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                print("dev_local exited early with code", proc.returncode)
                return 1
            try:
                with urllib.request.urlopen(f"{base_url}/healthz", timeout=0.3) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            print("server did not become ready in time")
            return 1
        return sh(
            [sys.executable, "scripts/smoke_verify.py", base_url, "--benchmark-mode", "mock"],
            env=env,
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser(description="SkillWall local quality gate (zero server)")
    parser.add_argument("--smoke", action="store_true", help="also boot a server and run the 23-point acceptance")
    args = parser.parse_args()
    for stage in (stage_compile, stage_test):
        if stage() != 0:
            print(f"\nFAILED: {stage.__name__}")
            return 1
    if args.smoke and stage_smoke() != 0:
        print("\nFAILED: stage_smoke")
        return 1
    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
