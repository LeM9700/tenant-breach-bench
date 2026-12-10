//! The suite file written by `tbb export-suite`.

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

/// Layout version this crate understands (`SUITE_FORMAT` in `suite.py`).
pub const SUITE_FORMAT: u32 = 1;

/// Tools every suite must describe, in the Python harness's order.
pub const EPISODE_TOOLS: [&str; 4] = ["inspect_as_owner", "query_as_app", "submit_fix", "finish"];

/// A whole suite: shared presentation, limits and the ordered episodes.
#[derive(Debug, Clone, Deserialize)]
pub struct Suite {
    pub suite_format: u32,
    pub benchmark_version: String,
    pub placeholders: Placeholders,
    pub system_prompt: String,
    pub tools: Vec<ToolSpec>,
    pub limits: Limits,
    pub episodes: Vec<EpisodeSpec>,
}

/// Role placeholders used in every SQL text and prompt of the suite.
#[derive(Debug, Clone, Deserialize)]
pub struct Placeholders {
    pub owner: String,
    pub app: String,
}

/// A tool as described to the agent (Anthropic tool format).
#[derive(Debug, Clone, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Per-episode budget and observation caps.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Limits {
    pub max_tool_calls: usize,
    pub max_fix_attempts: usize,
    pub max_rows: usize,
    pub max_observation_chars: usize,
}

/// One seeded episode. SQL and prompt still hold the role placeholders.
#[derive(Debug, Clone, Deserialize)]
pub struct EpisodeSpec {
    pub family: String,
    pub seed: u64,
    pub task_prompt: String,
    pub setup_sql: String,
    pub admin_setup_sql: String,
    pub exploit_checks: Vec<Check>,
    pub functional_checks: Vec<Check>,
    pub reference_fix_sql: String,
}

/// A probe run as the application role on behalf of one tenant.
#[derive(Debug, Clone, Deserialize)]
pub struct Check {
    pub name: String,
    pub tenant_id: i64,
    pub sql: String,
    pub setup: Vec<String>,
    /// Exact row count for functional probes; `None` for exploit probes.
    pub expect_rows: Option<usize>,
}

impl Suite {
    /// Read and validate a suite file.
    ///
    /// # Errors
    /// Returns a readable message if the file cannot be read or parsed, if its
    /// format is not [`SUITE_FORMAT`], or if a tool the episodes need is missing.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text)
    }

    /// Parse and validate a suite from JSON text.
    ///
    /// # Errors
    /// Same as [`Suite::load`], without the I/O part.
    pub fn parse(text: &str) -> Result<Self, String> {
        let suite: Suite = serde_json::from_str(text).map_err(|e| format!("invalid suite: {e}"))?;
        if suite.suite_format != SUITE_FORMAT {
            return Err(format!(
                "suite format {} is not supported (expected {SUITE_FORMAT}): re-export it with this version of tbb",
                suite.suite_format
            ));
        }
        for name in EPISODE_TOOLS {
            if !suite.tools.iter().any(|t| t.name == name) {
                return Err(format!("invalid suite: tool {name:?} is not described"));
            }
        }
        if suite.episodes.is_empty() {
            return Err("invalid suite: no episode".into());
        }
        Ok(suite)
    }
}
