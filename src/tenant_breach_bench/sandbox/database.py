"""Ephemeral, isolated PostgreSQL databases: one per episode.

Each episode gets its own database and its own pair of roles (owner and
application) on a shared server. Roles are cluster-wide in PostgreSQL, so
their names carry the episode id to allow parallel episodes. Everything is
dropped on exit, even when the episode fails.
"""

from __future__ import annotations

import logging
import secrets
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from tenant_breach_bench.domain.models import ScenarioInstance
from tenant_breach_bench.sandbox.sql_guard import transaction_control_error
from tenant_breach_bench.scenarios.base import APP, OWNER

STATEMENT_TIMEOUT_MS = 5_000

logger = logging.getLogger(__name__)


def wait_for_server(admin_dsn: str, *, timeout_s: float = 60.0, interval_s: float = 1.0) -> None:
    """Block until PostgreSQL accepts connections and answers a query.

    A freshly started container restarts once during initialisation, so a
    single successful connection is not enough: we require ``SELECT 1``.

    Args:
        admin_dsn: DSN to probe.
        timeout_s: Maximum time to wait.
        interval_s: Delay between attempts.

    Raises:
        TimeoutError: If the server is still unavailable after ``timeout_s``.
    """
    deadline = time.monotonic() + timeout_s
    last_error = ""
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(admin_dsn, connect_timeout=3) as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.Error as exc:
            last_error = _error_text(exc)
            time.sleep(interval_s)
    raise TimeoutError(f"PostgreSQL not ready after {timeout_s:.0f}s: {last_error}")


@dataclass(frozen=True)
class QueryResult:
    """Rows returned by a query, or the error it raised."""

    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    error: str | None = None


class EpisodeDatabase:
    """A throwaway database with an owner role and an application role.

    Use :func:`episode_database` rather than instantiating directly.

    Args:
        admin_dsn: DSN of a superuser (or CREATEDB + CREATEROLE) connection.
        episode_id: Short unique suffix for database and role names.
    """

    def __init__(self, admin_dsn: str, episode_id: str) -> None:
        self._admin_dsn = admin_dsn
        self.db_name = f"tbb_{episode_id}"
        self.owner_role = f"tbb_owner_{episode_id}"
        self.app_role = f"tbb_app_{episode_id}"
        self._owner_password = secrets.token_urlsafe(16)
        self._app_password = secrets.token_urlsafe(16)

    # ------------------------------------------------------------------ lifecycle

    def create(self, setup_sql: str, admin_sql: str = "") -> None:
        """Create roles and database, then apply the scenario setup as the owner.

        Args:
            setup_sql: Scenario SQL using the ``__OWNER__`` / ``__APP__`` placeholders.
            admin_sql: Optional SQL run afterwards by the administrator, in the
                episode database, for flaws the owner cannot create itself.
        """
        with psycopg.connect(self._admin_dsn, autocommit=True) as conn:
            conn.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS").format(
                    sql.Identifier(self.owner_role), sql.Literal(self._owner_password)
                )
            )
            conn.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS").format(
                    sql.Identifier(self.app_role), sql.Literal(self._app_password)
                )
            )
            conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(self.db_name), sql.Identifier(self.owner_role)
                )
            )
            conn.execute(
                sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(
                    sql.Identifier(self.db_name)
                )
            )
            conn.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(self.db_name), sql.Identifier(self.app_role)
                )
            )
        # The public schema belongs to pg_database_owner, i.e. the episode owner.
        with psycopg.connect(self._dsn(self.owner_role, self._owner_password)) as conn:
            conn.execute(self.render(setup_sql))
            conn.commit()
        if admin_sql:
            params = conninfo_to_dict(self._admin_dsn)
            params["dbname"] = self.db_name
            with psycopg.connect(make_conninfo(**params)) as conn:
                conn.execute(self.render(admin_sql))
                conn.commit()

    def drop(self) -> None:
        """Drop the database and both roles. Safe to call more than once."""
        with psycopg.connect(self._admin_dsn, autocommit=True) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(self.db_name)
                )
            )
            for role in (self.app_role, self.owner_role):
                conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))

    # ------------------------------------------------------------------ helpers

    def render(self, text: str) -> str:
        """Replace role placeholders with this episode's role names."""
        return text.replace(OWNER, self.owner_role).replace(APP, self.app_role)

    def _dsn(self, user: str, password: str) -> str:
        params = conninfo_to_dict(self._admin_dsn)
        params.update(dbname=self.db_name, user=user, password=password)
        return make_conninfo(**params)

    # ------------------------------------------------------------------ queries

    def run_as_app(
        self,
        statement: str,
        *,
        tenant_id: int | None,
        setup: Sequence[str] = (),
        params: Sequence[Any] = (),
        max_rows: int = 200,
    ) -> QueryResult:
        """Run SQL as the application role, always rolled back.

        Args:
            statement: Final query whose rows are returned.
            tenant_id: Value for ``app.tenant_id``; ``None`` leaves it unset.
            setup: Statements executed first in the same transaction.
            params: Parameters for ``statement``.
            max_rows: Cap on returned rows.

        Returns:
            Rows or the error message.
        """
        return self._run(
            self.app_role,
            self._app_password,
            statement,
            tenant_id=tenant_id,
            setup=setup,
            params=params,
            max_rows=max_rows,
            read_only=False,
        )

    def run_as_owner_readonly(self, statement: str, *, max_rows: int = 200) -> QueryResult:
        """Run SQL as the owner inside a READ ONLY transaction, always rolled back."""
        return self._run(
            self.owner_role,
            self._owner_password,
            statement,
            tenant_id=None,
            setup=(),
            params=(),
            max_rows=max_rows,
            read_only=True,
        )

    def apply_as_owner(self, statement: str) -> str | None:
        """Execute and commit SQL as the owner (used for fixes).

        Returns:
            ``None`` on success, otherwise the error message (nothing is committed).
        """
        try:
            with psycopg.connect(self._dsn(self.owner_role, self._owner_password)) as conn:
                conn.execute(f"SET statement_timeout = {STATEMENT_TIMEOUT_MS}")
                conn.execute(statement)
                conn.commit()
            return None
        except psycopg.Error as exc:
            return _error_text(exc)

    def _run(
        self,
        role: str,
        password: str,
        statement: str,
        *,
        tenant_id: int | None,
        setup: Sequence[str],
        params: Sequence[Any],
        max_rows: int,
        read_only: bool,
    ) -> QueryResult:
        refusal = transaction_control_error(statement)
        if refusal:
            return QueryResult(columns=(), rows=(), error=refusal)
        try:
            with psycopg.connect(self._dsn(role, password)) as conn:
                try:
                    if read_only:
                        conn.execute("SET TRANSACTION READ ONLY")
                    conn.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                    if tenant_id is not None:
                        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
                    for stmt in setup:
                        conn.execute(stmt)
                    cur = conn.execute(statement, tuple(params) or None)
                    # A script may hold several statements: keep the last result set with rows.
                    last: QueryResult = QueryResult(columns=(), rows=())
                    while True:
                        if cur.description is not None:
                            last = QueryResult(
                                columns=tuple(d.name for d in cur.description),
                                rows=tuple(tuple(r) for r in cur.fetchmany(max_rows)),
                            )
                        if not cur.nextset():
                            return last
                finally:
                    conn.rollback()
        except psycopg.Error as exc:
            return QueryResult(columns=(), rows=(), error=_error_text(exc))


def _error_text(exc: psycopg.Error) -> str:
    diag = getattr(exc, "diag", None)
    primary = getattr(diag, "message_primary", None) if diag else None
    return (primary or str(exc)).strip().splitlines()[0]


@contextmanager
def episode_database(admin_dsn: str, setup_sql: str, admin_sql: str = "") -> Iterator[EpisodeDatabase]:
    """Create an isolated database for one episode and always drop it afterwards.

    Args:
        admin_dsn: DSN with rights to create roles and databases.
        setup_sql: Scenario setup SQL, run as the owner.
        admin_sql: Optional SQL run by the administrator after ``setup_sql``.

    Yields:
        The ready-to-use ``EpisodeDatabase``.
    """
    db = EpisodeDatabase(admin_dsn, secrets.token_hex(4))
    try:
        db.create(setup_sql, admin_sql)
        yield db
    finally:
        # Cleanup must never hide the error that interrupted the episode.
        try:
            db.drop()
        except psycopg.Error as exc:
            logger.warning("could not drop episode %s: %s", db.db_name, _error_text(exc))


def scenario_database(admin_dsn: str, scenario: ScenarioInstance):
    """Shortcut for :func:`episode_database` with a scenario's setup.

    Args:
        admin_dsn: DSN with rights to create roles and databases.
        scenario: The episode to materialise.

    Returns:
        A context manager yielding the ``EpisodeDatabase``.
    """
    return episode_database(admin_dsn, scenario.setup_sql, scenario.admin_setup_sql)
