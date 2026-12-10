//! Refuse agent SQL that would end the harness transaction.
//!
//! Same rule as `sandbox/sql_guard.py`, on the same parser (libpg_query): a
//! script sent with the simple query protocol that contains `COMMIT`, `END`,
//! `PREPARE TRANSACTION`, `COMMIT/ROLLBACK PREPARED`, or a `ROLLBACK`/`ABORT`
//! that is not its last statement would let the statements after it commit,
//! although the tool promises a rollback.

use pg_query::protobuf::TransactionStmtKind as Kind;
use pg_query::NodeEnum;

/// Message returned to the agent for a refused script (identical to Python's).
pub const REFUSAL: &str =
    "statements that end the transaction (COMMIT, END, PREPARE TRANSACTION, or ROLLBACK \
before the last statement) are not allowed here: this tool always rolls back";

/// Why `script` must not run inside a rolled-back tool, or `None` if it may.
///
/// A script the parser rejects is refused with the parser's message, which is
/// the one PostgreSQL would have returned.
pub fn transaction_control_error(script: &str) -> Option<String> {
    match statement_kinds(script) {
        Err(message) => Some(message),
        Ok(kinds) if ends_early(&kinds) => Some(REFUSAL.to_string()),
        Ok(_) => None,
    }
}

/// True when a statement ends the transaction before the script does.
/// An unparsable script returns `false`: it cannot run at all.
pub fn ends_transaction_early(script: &str) -> bool {
    statement_kinds(script).map(|k| ends_early(&k)).unwrap_or(false)
}

/// For each top-level statement, its transaction-control kind if it is one.
fn statement_kinds(script: &str) -> Result<Vec<Option<Kind>>, String> {
    let parsed = pg_query::parse(script, pg_query::ParserOptions::default()).map_err(|e| match e {
        pg_query::Error::Parse(message) => message,
        other => other.to_string(),
    })?;
    Ok(parsed
        .protobuf
        .stmts
        .iter()
        .map(|raw| match raw.stmt.as_ref().and_then(|n| n.node.as_ref()) {
            Some(NodeEnum::TransactionStmt(t)) => Kind::try_from(t.kind).ok(),
            _ => None,
        })
        .collect())
}

fn ends_early(kinds: &[Option<Kind>]) -> bool {
    let last = kinds.len().saturating_sub(1);
    kinds.iter().enumerate().any(|(index, kind)| match kind {
        Some(Kind::TransStmtRollback) => index != last,
        Some(
            Kind::TransStmtCommit
            | Kind::TransStmtPrepare
            | Kind::TransStmtCommitPrepared
            | Kind::TransStmtRollbackPrepared,
        ) => true,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIX: &str = "ALTER TABLE t ENABLE ROW LEVEL SECURITY;";

    #[test]
    fn scripts_ending_the_transaction_are_refused() {
        for script in [
            "COMMIT; {fix} SELECT 1",
            "commit; {fix} select 1",
            "END; {fix} SELECT 1",
            "ROLLBACK; {fix} SELECT 1",
            "ABORT; {fix} SELECT 1",
            "SELECT 1; /* ; */ ROLLBACK AND CHAIN; {fix} SELECT 1",
            "PREPARE TRANSACTION 'x'; {fix} SELECT 1",
            "SELECT 1; COMMIT",
        ] {
            let script = script.replace("{fix}", FIX);
            assert_eq!(transaction_control_error(&script).as_deref(), Some(REFUSAL), "{script}");
            assert!(ends_transaction_early(&script), "{script}");
        }
    }

    #[test]
    fn scripts_keeping_the_transaction_are_accepted() {
        for script in [
            "SELECT 1",
            "SELECT 'COMMIT; ROLLBACK'",
            "-- COMMIT;\nSELECT 1",
            "CREATE FUNCTION public.f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN COMMIT; RETURN 1; END $$; SELECT 1",
            "BEGIN; SELECT 1; ROLLBACK",
            "SAVEPOINT a; SELECT 1; ROLLBACK TO SAVEPOINT a; RELEASE a; SELECT 2",
            "ROLLBACK AND CHAIN",
        ] {
            assert_eq!(transaction_control_error(script), None, "{script}");
        }
    }

    #[test]
    fn unparsable_sql_is_refused_with_the_parser_message() {
        assert_eq!(
            transaction_control_error("SELEC 1").as_deref(),
            Some("syntax error at or near \"SELEC\"")
        );
        assert!(!ends_transaction_early("SELEC 1"));
    }
}
