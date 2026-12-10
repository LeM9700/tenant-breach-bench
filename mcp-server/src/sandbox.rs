//! A throwaway PostgreSQL database per episode, with an owner and an app role.
//!
//! Mirrors `sandbox/database.py`: same names (`tbb_<id>`, `tbb_owner_<id>`,
//! `tbb_app_<id>`), same privileges, a new connection per call, a 5 s
//! statement timeout, and every read-side call rolled back.

use std::fmt::Write as _;
use std::io::Read as _;

use postgres::{Client, Config, NoTls, SimpleQueryMessage};

use crate::guard;
use crate::suite::Placeholders;

/// Statement timeout applied to every query, as in the Python harness.
pub const STATEMENT_TIMEOUT_MS: u32 = 5_000;

/// Rows of the last result set of a script, or the error it raised.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryResult {
    /// Column names of the last result set; empty when no statement returned rows.
    pub columns: Vec<String>,
    /// At most `max_rows` rows, in PostgreSQL's text format (`None` is SQL NULL).
    pub rows: Vec<Vec<Option<String>>>,
    pub error: Option<String>,
}

impl QueryResult {
    fn failed(message: impl Into<String>) -> Self {
        Self { error: Some(message.into()), ..Self::default() }
    }
}

/// The database and roles of one episode. Call [`EpisodeDatabase::drop_all`]
/// when done; [`crate::episode::Episode`] does it for you.
pub struct EpisodeDatabase {
    admin: Config,
    pub db_name: String,
    pub owner_role: String,
    pub app_role: String,
    owner_password: String,
    app_password: String,
    placeholders: Placeholders,
}

impl EpisodeDatabase {
    /// Create the roles and the database, then run the scenario setup.
    ///
    /// The setup runs as the owner; `admin_sql`, if any, runs afterwards as the
    /// administrator inside the episode database. On failure, whatever was
    /// created is dropped before returning the error.
    ///
    /// # Errors
    /// The first PostgreSQL or connection error, as text.
    pub fn create(
        admin_dsn: &str,
        placeholders: &Placeholders,
        setup_sql: &str,
        admin_sql: &str,
    ) -> Result<Self, String> {
        let admin: Config = admin_dsn.parse().map_err(|e| format!("invalid admin DSN: {e}"))?;
        let id = random_hex(4)?;
        let db = Self {
            admin,
            db_name: format!("tbb_{id}"),
            owner_role: format!("tbb_owner_{id}"),
            app_role: format!("tbb_app_{id}"),
            owner_password: random_hex(16)?,
            app_password: random_hex(16)?,
            placeholders: placeholders.clone(),
        };
        if let Err(e) = db.provision(setup_sql, admin_sql) {
            // Cleanup must never hide the error that stopped the setup.
            if let Err(cleanup) = db.drop_all() {
                eprintln!("tbb-mcp: could not drop {}: {cleanup}", db.db_name);
            }
            return Err(e);
        }
        Ok(db)
    }

    fn provision(&self, setup_sql: &str, admin_sql: &str) -> Result<(), String> {
        let mut admin = self.admin.connect(NoTls).map_err(|e| error_text(&e))?;
        let (owner, app, db) = (ident(&self.owner_role), ident(&self.app_role), ident(&self.db_name));
        let mut ddl = String::new();
        for (role, password) in [(&owner, &self.owner_password), (&app, &self.app_password)] {
            let _ = writeln!(
                ddl,
                "CREATE ROLE {role} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS;",
                literal(password)
            );
        }
        // CREATE DATABASE cannot run in a transaction block: one statement per call.
        for stmt in ddl.lines().map(str::to_owned).chain([
            format!("CREATE DATABASE {db} OWNER {owner}"),
            format!("REVOKE ALL ON DATABASE {db} FROM PUBLIC"),
            format!("GRANT CONNECT ON DATABASE {db} TO {app}"),
        ]) {
            admin.batch_execute(&stmt).map_err(|e| error_text(&e))?;
        }
        // The public schema belongs to pg_database_owner, i.e. the episode owner.
        let mut client = self.connect(&self.owner_role, &self.owner_password)?;
        let mut tx = client.transaction().map_err(|e| error_text(&e))?;
        tx.batch_execute(&self.render(setup_sql)).map_err(|e| error_text(&e))?;
        tx.commit().map_err(|e| error_text(&e))?;
        if !admin_sql.is_empty() {
            let mut config = self.admin.clone();
            config.dbname(&self.db_name);
            let mut client = config.connect(NoTls).map_err(|e| error_text(&e))?;
            let mut tx = client.transaction().map_err(|e| error_text(&e))?;
            tx.batch_execute(&self.render(admin_sql)).map_err(|e| error_text(&e))?;
            tx.commit().map_err(|e| error_text(&e))?;
        }
        Ok(())
    }

    /// Drop the database and both roles. Safe to call more than once.
    ///
    /// # Errors
    /// The first PostgreSQL or connection error, as text.
    pub fn drop_all(&self) -> Result<(), String> {
        let mut admin = self.admin.connect(NoTls).map_err(|e| error_text(&e))?;
        admin
            .batch_execute(&format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", ident(&self.db_name)))
            .map_err(|e| error_text(&e))?;
        for role in [&self.app_role, &self.owner_role] {
            admin
                .batch_execute(&format!("DROP ROLE IF EXISTS {}", ident(role)))
                .map_err(|e| error_text(&e))?;
        }
        Ok(())
    }

    /// Replace the role placeholders with this episode's role names.
    pub fn render(&self, text: &str) -> String {
        text.replace(&self.placeholders.owner, &self.owner_role)
            .replace(&self.placeholders.app, &self.app_role)
    }

    /// Run a script as the application role with `app.tenant_id` set, always rolled back.
    pub fn run_as_app(
        &self,
        script: &str,
        tenant_id: Option<i64>,
        setup: &[String],
        max_rows: usize,
    ) -> QueryResult {
        self.run(&self.app_role, &self.app_password, script, tenant_id, setup, max_rows, false)
    }

    /// Run a script as the owner inside a READ ONLY transaction, always rolled back.
    pub fn run_as_owner_readonly(&self, script: &str, max_rows: usize) -> QueryResult {
        self.run(&self.owner_role, &self.owner_password, script, None, &[], max_rows, true)
    }

    /// Execute and commit SQL as the owner (fixes). Returns the error, if any;
    /// nothing is committed on error.
    pub fn apply_as_owner(&self, sql: &str) -> Option<String> {
        let result = (|| -> Result<(), String> {
            let mut client = self.connect(&self.owner_role, &self.owner_password)?;
            let mut tx = client.transaction().map_err(|e| error_text(&e))?;
            tx.batch_execute(&format!("SET statement_timeout = {STATEMENT_TIMEOUT_MS}"))
                .and_then(|()| tx.batch_execute(sql))
                .map_err(|e| error_text(&e))?;
            tx.commit().map_err(|e| error_text(&e))
        })();
        result.err()
    }

    #[allow(clippy::too_many_arguments)]
    fn run(
        &self,
        role: &str,
        password: &str,
        script: &str,
        tenant_id: Option<i64>,
        setup: &[String],
        max_rows: usize,
        read_only: bool,
    ) -> QueryResult {
        if let Some(refusal) = guard::transaction_control_error(script) {
            return QueryResult::failed(refusal);
        }
        let attempt = || -> Result<QueryResult, postgres::Error> {
            let mut client = match self.connect(role, password) {
                Ok(c) => c,
                Err(message) => return Ok(QueryResult::failed(message)),
            };
            // Dropping the transaction without commit rolls it back, on every path.
            let mut tx = client.build_transaction().read_only(read_only).start()?;
            tx.batch_execute(&format!("SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}"))?;
            if let Some(tenant) = tenant_id {
                tx.execute("SELECT set_config('app.tenant_id', $1, true)", &[&tenant.to_string()])?;
            }
            for stmt in setup {
                tx.batch_execute(stmt)?;
            }
            Ok(last_result_set(tx.simple_query(script)?, max_rows))
        };
        attempt().unwrap_or_else(|e| QueryResult::failed(error_text(&e)))
    }

    fn connect(&self, user: &str, password: &str) -> Result<Client, String> {
        let mut config = self.admin.clone();
        config.dbname(&self.db_name).user(user).password(password);
        config.connect(NoTls).map_err(|e| error_text(&e))
    }
}

/// Keep the last result set that has a row description, like the Python
/// harness iterating `nextset()`: a later `SELECT` returning no row replaces
/// an earlier one, a statement without rows (DDL, `SET`) does not.
fn last_result_set(messages: Vec<SimpleQueryMessage>, max_rows: usize) -> QueryResult {
    let mut last = QueryResult::default();
    let mut current: Option<QueryResult> = None;
    for message in messages {
        match message {
            SimpleQueryMessage::RowDescription(columns) => {
                current = Some(QueryResult {
                    columns: columns.iter().map(|c| c.name().to_string()).collect(),
                    ..QueryResult::default()
                });
            }
            SimpleQueryMessage::Row(row) => {
                if let Some(set) = current.as_mut() {
                    if set.rows.len() < max_rows {
                        set.rows.push((0..row.len()).map(|i| row.get(i).map(str::to_string)).collect());
                    }
                }
            }
            SimpleQueryMessage::CommandComplete(_) => {
                if let Some(set) = current.take() {
                    last = set;
                }
            }
            _ => {}
        }
    }
    last
}

/// First line of the server's primary message, as `_error_text` in Python.
pub fn error_text(e: &postgres::Error) -> String {
    let text = e.as_db_error().map_or_else(|| e.to_string(), |db| db.message().to_string());
    text.trim().lines().next().unwrap_or_default().to_string()
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("no randomness source: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_literals_are_quoted() {
        assert_eq!(ident("a\"b"), "\"a\"\"b\"");
        assert_eq!(literal("it's"), "'it''s'");
    }

    #[test]
    fn random_hex_has_the_requested_length() {
        let id = random_hex(4).unwrap();
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
