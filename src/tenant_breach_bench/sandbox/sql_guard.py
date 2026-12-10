"""Reject agent SQL that would end the harness's transaction.

``query_as_app`` and ``inspect_as_owner`` promise that nothing persists: the
script runs inside a transaction that the harness rolls back. A script is sent
with the simple query protocol, so a ``COMMIT`` (or ``END``, ``ROLLBACK``,
``ABORT``) in the middle of it ends that transaction, and every statement after
it runs in a new implicit transaction that PostgreSQL commits. Without this
guard, ``inspect_as_owner("ROLLBACK; ALTER TABLE …")`` commits a fix without
spending a fix attempt, and ``query_as_app`` can persist what the application
role writes.

The script is parsed with PostgreSQL's own parser (libpg_query, through
``pglast``) rather than split on ``;``, so dollar-quoted bodies, comments and
string literals cannot hide or fake a statement. The Rust MCP server applies
the same rule with the ``pg_query`` crate, which wraps the same parser.
"""

from __future__ import annotations

import re

import pglast
from pglast import ast
from pglast.enums.parsenodes import TransactionStmtKind as Kind

#: Statements that end the current transaction. ``ROLLBACK``/``ABORT`` is still
#: accepted as the last statement of a script, where nothing can follow it.
_ENDS_TRANSACTION = {
    Kind.TRANS_STMT_COMMIT,
    Kind.TRANS_STMT_ROLLBACK,
    Kind.TRANS_STMT_PREPARE,
    Kind.TRANS_STMT_COMMIT_PREPARED,
    Kind.TRANS_STMT_ROLLBACK_PREPARED,
}

_PARSER_LOCATION = re.compile(r", at index \d+$")


_REFUSAL = (
    "statements that end the transaction (COMMIT, END, PREPARE TRANSACTION, or ROLLBACK "
    "before the last statement) are not allowed here: this tool always rolls back"
)


def ends_transaction_early(script: str) -> bool:
    """True when a statement of ``script`` ends the transaction before the script does.

    Args:
        script: SQL, possibly several statements.

    Returns:
        ``False`` for an unparsable script (it cannot run at all).
    """
    try:
        statements = pglast.parse_sql(script)
    except pglast.parser.ParseError:
        return False
    return _ends_early(statements)


def transaction_control_error(script: str) -> str | None:
    """Explain why ``script`` must not run inside the harness transaction.

    Args:
        script: SQL sent by the agent, possibly several statements.

    Returns:
        ``None`` when the script is acceptable, otherwise the error shown to the
        agent. A script PostgreSQL cannot parse is rejected with the parser's
        message, which is the one the server would have returned.
    """
    try:
        statements = pglast.parse_sql(script)
    except pglast.parser.ParseError as exc:
        return _PARSER_LOCATION.sub("", str(exc))
    return _REFUSAL if _ends_early(statements) else None


def _ends_early(statements: tuple[ast.RawStmt, ...]) -> bool:
    last = len(statements) - 1
    for index, raw in enumerate(statements):
        stmt = raw.stmt
        if not isinstance(stmt, ast.TransactionStmt) or stmt.kind not in _ENDS_TRANSACTION:
            continue
        if stmt.kind == Kind.TRANS_STMT_ROLLBACK and index == last:
            continue
        return True
    return False
