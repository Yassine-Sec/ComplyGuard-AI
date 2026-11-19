"""One-command local and CI verification for the ComplyGuard code gates."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command: list[str], *, cwd: Path = ROOT) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require-postgres",
        action="store_true",
        help="fail unless disposable app, admin, and backup PostgreSQL URLs are set",
    )
    args = parser.parse_args()
    test_database = os.environ.get("COMPLYGUARD_TEST_DATABASE_URL")
    test_admin = os.environ.get("COMPLYGUARD_TEST_ADMIN_URL")
    test_backup = os.environ.get("COMPLYGUARD_TEST_BACKUP_URL")
    if args.require_postgres and (not test_database or not test_admin or not test_backup):
        raise SystemExit("Set COMPLYGUARD_TEST_DATABASE_URL, COMPLYGUARD_TEST_ADMIN_URL, and COMPLYGUARD_TEST_BACKUP_URL")

    python = sys.executable
    run([python, "-m", "compileall", "-q", "backend"])
    run([python, "backend/tests/run_all_tests.py"])

    node = shutil.which("node")
    if not node:
        raise SystemExit("Node.js is required to syntax-check the browser client")
    for script in ("frontend/app.js", "frontend/tailwind.config.js", "website/site.js", "website/demo.js"):
        run([node, "--check", script])

    if test_database and test_admin and test_backup:
        print("PostgreSQL RLS, backup-role, and migration integration tests ran as part of unittest discovery.", flush=True)
    elif test_database:
        print("Some PostgreSQL integration tests ran; set COMPLYGUARD_TEST_ADMIN_URL and COMPLYGUARD_TEST_BACKUP_URL for all database tests.", flush=True)
    else:
        print("PostgreSQL integration tests skipped: set COMPLYGUARD_TEST_DATABASE_URL to a disposable migrated database.", flush=True)

    if os.environ.get("COMPLYGUARD_VERIFY_DOCKER_CONFIG") == "1":
        if not shutil.which("docker"):
            raise SystemExit("Docker verification was requested but Docker is not installed")
        run(["docker", "compose", "--env-file", ".env", "-f", "docker/docker-compose.yml", "config"])


if __name__ == "__main__":
    main()
