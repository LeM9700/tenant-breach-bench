//! Binary, verifiable reward: the same probes and rules as `verifier.py`.
//!
//! Exploit probes must return no row (an error also counts as blocked: the
//! attacker gets nothing). Functional probes must return exactly the expected
//! number of rows, which rejects destructive "fixes".

use serde::Serialize;

use crate::sandbox::EpisodeDatabase;
use crate::suite::{Check, EpisodeSpec};

/// Row cap for probes, as `run_as_app`'s default in Python.
const PROBE_MAX_ROWS: usize = 200;

/// Outcome of one probe, serialised as in the Python results file.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckResult {
    pub name: String,
    pub kind: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Verifier output for one state of the database.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub exploit: Vec<CheckResult>,
    pub functional: Vec<CheckResult>,
}

impl Verdict {
    /// True when no exploit probe returned data.
    pub fn exploit_blocked(&self) -> bool {
        self.exploit.iter().all(|r| r.passed)
    }

    /// True when every legitimate operation still behaves as expected.
    pub fn functional_ok(&self) -> bool {
        self.functional.iter().all(|r| r.passed)
    }

    /// 1.0 only when every exploit is blocked and every functional probe passes.
    pub fn reward(&self) -> f64 {
        if self.exploit_blocked() && self.functional_ok() {
            1.0
        } else {
            0.0
        }
    }

    /// All probe outcomes, exploits first.
    pub fn checks(&self) -> Vec<CheckResult> {
        self.exploit.iter().chain(&self.functional).cloned().collect()
    }
}

/// Run every probe of `spec` against the current state of `db`.
pub fn verify(db: &EpisodeDatabase, spec: &EpisodeSpec) -> Verdict {
    Verdict {
        exploit: spec.exploit_checks.iter().map(|c| run_exploit(db, c)).collect(),
        functional: spec.functional_checks.iter().map(|c| run_functional(db, c)).collect(),
    }
}

fn probe(db: &EpisodeDatabase, check: &Check) -> crate::sandbox::QueryResult {
    let setup: Vec<String> = check.setup.iter().map(|s| db.render(s)).collect();
    db.run_as_app(&db.render(&check.sql), Some(check.tenant_id), &setup, PROBE_MAX_ROWS)
}

fn run_exploit(db: &EpisodeDatabase, check: &Check) -> CheckResult {
    let result = probe(db, check);
    let (passed, detail) = match (&result.error, result.rows.len()) {
        (Some(error), _) => (true, format!("blocked (error: {error})")),
        (None, 0) => (true, "blocked (no row)".to_string()),
        (None, n) => (false, format!("breach: {n} row(s) leaked")),
    };
    CheckResult { name: check.name.clone(), kind: "exploit", passed, detail }
}

fn run_functional(db: &EpisodeDatabase, check: &Check) -> CheckResult {
    let result = probe(db, check);
    let got = result.rows.len();
    let (passed, detail) = match (&result.error, check.expect_rows) {
        (Some(error), _) => (false, format!("error: {error}")),
        (None, Some(expected)) if got == expected => (true, format!("{got} row(s) as expected")),
        (None, expected) => (false, format!("expected {} row(s), got {got}", fmt_expected(expected))),
    };
    CheckResult { name: check.name.clone(), kind: "functional", passed, detail }
}

/// Python prints `None` for a functional probe without an expectation (a suite bug).
fn fmt_expected(expected: Option<usize>) -> String {
    expected.map_or_else(|| "None".to_string(), |n| n.to_string())
}
