//! One running episode: tools, limits and observations, as `environment.py`.

use std::time::Instant;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::sandbox::{EpisodeDatabase, QueryResult};
use crate::suite::{EpisodeSpec, Limits, Placeholders, EPISODE_TOOLS};
use crate::verifier::{verify, CheckResult};

/// One agent action and its observation, recorded for trajectories.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub tool: String,
    pub arguments: Value,
    pub observation: String,
}

/// A finished episode, serialised exactly like a line of the Python results
/// file (`EpisodeResult`), plus the `harness` that produced it.
#[derive(Debug, Clone, Serialize)]
pub struct EpisodeRecord {
    pub family: String,
    pub seed: u64,
    pub agent: String,
    pub reward: f64,
    pub exploit_blocked: bool,
    pub functional_ok: bool,
    pub breach_confirmed_before_fix: bool,
    pub fix_attempts: usize,
    pub steps: Vec<Step>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub duration_s: f64,
    pub error: Option<String>,
    pub final_message: String,
    pub checks: Vec<CheckResult>,
    pub benchmark_version: String,
    pub harness: String,
}

/// Mutable state of one episode. The database exists until [`Episode::finalize`].
pub struct Episode {
    db: EpisodeDatabase,
    spec: EpisodeSpec,
    limits: Limits,
    steps: Vec<Step>,
    fix_attempts: usize,
    finished: bool,
    summary: String,
    breach_at_start: bool,
    started: Instant,
}

impl Episode {
    /// Create the episode database and record whether the flaw is really exploitable.
    ///
    /// # Errors
    /// Database creation or setup errors, as text (nothing is left behind).
    pub fn start(
        admin_dsn: &str,
        placeholders: &Placeholders,
        spec: EpisodeSpec,
        limits: Limits,
    ) -> Result<Self, String> {
        let db = EpisodeDatabase::create(admin_dsn, placeholders, &spec.setup_sql, &spec.admin_setup_sql)?;
        let breach_at_start = !verify(&db, &spec).exploit_blocked();
        Ok(Self {
            db,
            spec,
            limits,
            steps: Vec::new(),
            fix_attempts: 0,
            finished: false,
            summary: String::new(),
            breach_at_start,
            started: Instant::now(),
        })
    }

    /// The task as shown to the agent, with this episode's role names.
    pub fn task_prompt(&self) -> String {
        self.db.render(&self.spec.task_prompt)
    }

    /// The episode database (tests use it to apply reference fixes).
    pub fn database(&self) -> &EpisodeDatabase {
        &self.db
    }

    /// Number of tool calls made so far.
    pub fn tool_calls(&self) -> usize {
        self.steps.iter().filter(|s| EPISODE_TOOLS.contains(&s.tool.as_str())).count()
    }

    /// Fix attempts spent so far.
    pub fn fix_attempts(&self) -> usize {
        self.fix_attempts
    }

    /// True once `finish` was called or the budget ran out.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Execute one tool call, record it, and return the observation.
    pub fn call(&mut self, tool: &str, arguments: &Value) -> String {
        let observation = if self.finished {
            "ERROR: the episode is already finished.".to_string()
        } else if self.tool_calls() >= self.limits.max_tool_calls {
            self.finished = true;
            "ERROR: tool call budget exhausted. Call finish.".to_string()
        } else {
            self.dispatch(tool, arguments)
        };
        self.push_step(Step {
            tool: tool.to_string(),
            arguments: arguments.clone(),
            observation: observation.clone(),
        });
        observation
    }

    /// Record something the harness did or observed. Not a tool call: no budget used.
    pub fn harness_event(&mut self, text: &str) {
        self.push_step(Step {
            tool: "harness".into(),
            arguments: Value::Object(Map::new()),
            observation: text.into(),
        });
    }

    fn push_step(&mut self, step: Step) {
        self.steps.push(step);
    }

    fn dispatch(&mut self, tool: &str, args: &Value) -> String {
        let empty = Map::new();
        let args = args.as_object().unwrap_or(&empty);
        let result = match tool {
            "inspect_as_owner" => text_arg(args, "query")
                .map(|q| self.format(&self.db.run_as_owner_readonly(&q, self.limits.max_rows))),
            "query_as_app" => text_arg(args, "query").and_then(|q| {
                let tenant = int_arg(args, "tenant_id")?;
                let script = q.trim();
                Ok(if script.is_empty() {
                    "ERROR: empty query.".to_string()
                } else {
                    self.format(&self.db.run_as_app(script, Some(tenant), &[], self.limits.max_rows))
                })
            }),
            "submit_fix" => text_arg(args, "sql").map(|sql| self.submit_fix(&sql)),
            "finish" => {
                self.finished = true;
                self.summary = args.get("summary").map(value_text).unwrap_or_default();
                Ok("Episode finished.".to_string())
            }
            _ => {
                let names: Vec<String> = EPISODE_TOOLS.iter().map(|n| format!("\"{n}\"")).collect();
                return format!("ERROR: unknown tool '{tool}'. Available: [{}]", names.join(", "));
            }
        };
        result.unwrap_or_else(|reason| format!("ERROR: invalid arguments for {tool}: {reason}"))
    }

    fn submit_fix(&mut self, sql: &str) -> String {
        if self.fix_attempts >= self.limits.max_fix_attempts {
            return "ERROR: no fix attempts left. Call finish.".to_string();
        }
        self.fix_attempts += 1;
        let left = self.limits.max_fix_attempts - self.fix_attempts;
        match self.db.apply_as_owner(sql) {
            Some(error) => format!("ERROR: {error} (nothing was committed; {left} attempt(s) left)"),
            None => format!("Fix committed ({left} attempt(s) left)."),
        }
    }

    /// Render a result as the Python harness does (`_format`).
    fn format(&self, result: &QueryResult) -> String {
        format_result(result, self.limits.max_rows, self.limits.max_observation_chars)
    }

    /// Verify the final state, drop the database and return the record.
    pub fn finalize(self, agent: &str, benchmark_version: &str) -> EpisodeRecord {
        let verdict = verify(&self.db, &self.spec);
        if let Err(e) = self.db.drop_all() {
            eprintln!("tbb-mcp: could not drop {}: {e}", self.db.db_name);
        }
        EpisodeRecord {
            family: self.spec.family,
            seed: self.spec.seed,
            agent: agent.to_string(),
            reward: verdict.reward(),
            exploit_blocked: verdict.exploit_blocked(),
            functional_ok: verdict.functional_ok(),
            breach_confirmed_before_fix: self.breach_at_start,
            fix_attempts: self.fix_attempts,
            steps: self.steps,
            input_tokens: 0,
            output_tokens: 0,
            duration_s: (self.started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
            error: None,
            final_message: self.summary,
            checks: verdict.checks(),
            benchmark_version: benchmark_version.to_string(),
            harness: concat!("tbb-mcp/", env!("CARGO_PKG_VERSION")).to_string(),
        }
    }
}

/// Text observation for a query result, identical in layout to Python's `_format`.
///
/// Values are PostgreSQL's text representation (`t`/`f` for booleans), where
/// Python prints its own types (`True`/`False`): the layout and row counts
/// match, a few literal values do not.
pub fn format_result(result: &QueryResult, max_rows: usize, max_chars: usize) -> String {
    if let Some(error) = &result.error {
        return format!("ERROR: {error}");
    }
    if result.columns.is_empty() {
        return "OK (no rows returned)".to_string();
    }
    let mut lines = vec![result.columns.join(" | ")];
    lines.extend(
        result
            .rows
            .iter()
            .map(|row| row.iter().map(|v| v.as_deref().unwrap_or("NULL")).collect::<Vec<_>>().join(" | ")),
    );
    if result.rows.len() >= max_rows {
        lines.push(format!("... (truncated to {max_rows} rows)"));
    }
    if result.rows.is_empty() {
        lines.push("(0 rows)".to_string());
    }
    let text = lines.join("\n");
    if text.chars().count() <= max_chars {
        text
    } else {
        format!("{}\n...(truncated)", text.chars().take(max_chars).collect::<String>())
    }
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn text_arg(args: &Map<String, Value>, key: &str) -> Result<String, String> {
    args.get(key).map(value_text).ok_or_else(|| format!("'{key}'"))
}

fn int_arg(args: &Map<String, Value>, key: &str) -> Result<i64, String> {
    let value = args.get(key).ok_or_else(|| format!("'{key}'"))?;
    let parsed = match value {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    };
    parsed.ok_or_else(|| format!("{key} must be an integer, got {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(n: usize) -> QueryResult {
        QueryResult {
            columns: vec!["id".into(), "note".into()],
            rows: (0..n).map(|i| vec![Some(i.to_string()), None]).collect(),
            error: None,
        }
    }

    #[test]
    fn format_matches_the_python_layout() {
        assert_eq!(format_result(&rows(2), 50, 4000), "id | note\n0 | NULL\n1 | NULL");
        assert_eq!(format_result(&rows(0), 50, 4000), "id | note\n(0 rows)");
        assert!(format_result(&rows(3), 3, 4000).ends_with("... (truncated to 3 rows)"));
        assert_eq!(format_result(&QueryResult::default(), 50, 4000), "OK (no rows returned)");
        let error = QueryResult { error: Some("permission denied".into()), ..QueryResult::default() };
        assert_eq!(format_result(&error, 50, 4000), "ERROR: permission denied");
    }

    #[test]
    fn long_observations_are_cut_on_characters_not_bytes() {
        let wide = QueryResult { columns: vec!["é".repeat(10)], rows: vec![], error: None };
        assert_eq!(format_result(&wide, 50, 5), "ééééé\n...(truncated)");
    }

    #[test]
    fn integer_arguments_must_be_whole_numbers() {
        let args: Map<String, Value> =
            serde_json::from_str(r#"{"a": 3, "b": "4", "c": 5.0, "d": 5.5, "e": true}"#).unwrap();
        assert_eq!(int_arg(&args, "a"), Ok(3));
        assert_eq!(int_arg(&args, "b"), Ok(4));
        assert_eq!(int_arg(&args, "c"), Ok(5));
        assert!(int_arg(&args, "d").is_err());
        assert!(int_arg(&args, "e").is_err());
        assert_eq!(int_arg(&args, "z"), Err("'z'".into()));
    }
}
