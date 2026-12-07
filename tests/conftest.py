"""Test fixtures: a real PostgreSQL server.

Uses ``TBB_ADMIN_DSN`` when set (CI provides a PostgreSQL service). Otherwise
starts a throwaway local cluster with ``initdb`` / ``pg_ctl`` if the binaries
are available, and skips database tests if not.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


def _find_pg_bin() -> Path | None:
    for candidate in [os.environ.get("PG_BIN"), *sorted(Path("/usr/lib/postgresql").glob("*/bin"))]:
        if candidate and (Path(candidate) / "initdb").exists():
            return Path(candidate)
    found = shutil.which("initdb")
    return Path(found).parent if found else None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def admin_dsn() -> Iterator[str]:
    """DSN of a superuser on a PostgreSQL 15+ server."""
    if dsn := os.environ.get("TBB_ADMIN_DSN"):
        yield dsn
        return

    pg_bin = _find_pg_bin()
    if pg_bin is None:
        pytest.skip("No PostgreSQL available: set TBB_ADMIN_DSN or install PostgreSQL 15+")

    datadir = Path(tempfile.mkdtemp(prefix="tbb-pg-"))
    port = _free_port()
    user = "tbb_admin"
    run_as = []
    if os.geteuid() == 0:  # initdb refuses to run as root
        subprocess.run(["chown", "-R", "nobody", str(datadir)], check=True)
        run_as = ["runuser", "-u", "nobody", "--"]
    subprocess.run(
        [*run_as, str(pg_bin / "initdb"), "-D", str(datadir / "data"), "-U", user,
         "--auth=trust", "-E", "UTF8"],
        check=True, capture_output=True,
    )
    subprocess.run(
        [*run_as, str(pg_bin / "pg_ctl"), "-D", str(datadir / "data"), "-w", "-l",
         str(datadir / "log"), "-o", f"-p {port} -k {datadir} -c listen_addresses=127.0.0.1",
         "start"],
        check=True, capture_output=True,
    )
    try:
        yield f"host=127.0.0.1 port={port} user={user} dbname=postgres"
    finally:
        subprocess.run(
            [*run_as, str(pg_bin / "pg_ctl"), "-D", str(datadir / "data"), "-m", "immediate", "stop"],
            capture_output=True,
        )
        shutil.rmtree(datadir, ignore_errors=True)
