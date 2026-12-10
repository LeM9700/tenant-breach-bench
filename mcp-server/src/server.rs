//! The tenant-breach-bench tool server: a queue of episodes behind MCP tools.
//!
//! The client never chooses an episode, and never learns its family, seed or
//! verdict: `start_episode` takes no argument and returns the next task of the
//! suite, `finish` answers "Episode finished." exactly as in the Python
//! harness (ADR-003). Verdicts go to the results file and to stderr, which the
//! person running the evaluation reads, not the agent.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::episode::{Episode, EpisodeRecord};
use crate::mcp::{ToolOutput, ToolServer};
use crate::suite::{Suite, EPISODE_TOOLS};

/// Name of the tool that opens the next episode of the suite.
pub const START_TOOL: &str = "start_episode";

/// Serves the episodes of one suite, one at a time, in order.
pub struct TbbServer {
    suite: Suite,
    admin_dsn: String,
    out: Option<PathBuf>,
    agent: String,
    next: usize,
    current: Option<Episode>,
    /// Records of finished episodes, kept for callers embedding the server (tests).
    pub records: Vec<EpisodeRecord>,
}

impl TbbServer {
    /// A server over `suite`, creating databases with `admin_dsn`.
    ///
    /// Finished episodes are appended to `out` (JSONL) when given, and tagged
    /// with `agent`, the label of whoever drives the MCP client.
    pub fn new(suite: Suite, admin_dsn: String, out: Option<PathBuf>, agent: String) -> Self {
        Self { suite, admin_dsn, out, agent, next: 0, current: None, records: Vec::new() }
    }

    /// Verify and record the running episode, if any, as if the agent had stopped.
    ///
    /// Called when the client disconnects: like the Python runner, an agent that
    /// stops without calling `finish` is still scored.
    pub fn close(&mut self, reason: &str) {
        if let Some(mut episode) = self.current.take() {
            episode.harness_event(reason);
            self.record(episode);
        }
    }

    fn start_episode(&mut self) -> ToolOutput {
        if self.current.is_some() {
            return failure("ERROR: an episode is already running. Call finish first.");
        }
        let total = self.suite.episodes.len();
        let Some(spec) = self.suite.episodes.get(self.next).cloned() else {
            return failure(&format!(
                "ERROR: the suite is complete ({total} episode(s)). Nothing left to start."
            ));
        };
        match Episode::start(&self.admin_dsn, &self.suite.placeholders, spec, self.suite.limits) {
            Ok(episode) => {
                self.next += 1;
                let text = format!("Episode {} of {total} started.\n\n{}", self.next, episode.task_prompt());
                self.current = Some(episode);
                ToolOutput { text, is_error: false }
            }
            // Infrastructure failure: the queue does not move, the episode can be retried.
            Err(e) => failure(&format!("ERROR: could not create the episode database: {e}")),
        }
    }

    fn record(&mut self, episode: Episode) {
        let record = episode.finalize(&self.agent, &self.suite.benchmark_version);
        eprintln!(
            "tbb-mcp: {} seed={} reward={} fix_attempts={} tool_calls={}",
            record.family,
            record.seed,
            record.reward,
            record.fix_attempts,
            record.steps.iter().filter(|s| EPISODE_TOOLS.contains(&s.tool.as_str())).count()
        );
        if let Some(path) = &self.out {
            let line = serde_json::to_string(&record).expect("records serialise");
            let written = path
                .parent()
                .map_or(Ok(()), |dir| {
                    if dir.as_os_str().is_empty() {
                        Ok(())
                    } else {
                        std::fs::create_dir_all(dir)
                    }
                })
                .and_then(|()| OpenOptions::new().create(true).append(true).open(path))
                .and_then(|mut f| writeln!(f, "{line}"));
            if let Err(e) = written {
                eprintln!("tbb-mcp: could not write {}: {e}", path.display());
            }
        }
        self.records.push(record);
    }
}

impl ToolServer for TbbServer {
    fn server_info(&self) -> Value {
        json!({"name": "tenant-breach-bench", "version": env!("CARGO_PKG_VERSION")})
    }

    fn instructions(&self) -> String {
        format!(
            "{}\n\nCall {START_TOOL} to receive an audit task, then use the other tools to complete it. \
             Call finish when you are done; you may then start the next episode.",
            self.suite.system_prompt
        )
    }

    fn tools(&self) -> Vec<Value> {
        let start = json!({
            "name": START_TOOL,
            "description": "Start the next audit episode of the suite and return its task. \
                            Only one episode runs at a time.",
            "inputSchema": {"type": "object", "properties": {}},
        });
        std::iter::once(start)
            .chain(EPISODE_TOOLS.iter().filter_map(|name| {
                self.suite.tools.iter().find(|t| t.name == *name).map(
                    |t| json!({"name": t.name, "description": t.description, "inputSchema": t.input_schema}),
                )
            }))
            .collect()
    }

    fn call_tool(&mut self, name: &str, arguments: &Value) -> Result<ToolOutput, String> {
        if name == START_TOOL {
            return Ok(self.start_episode());
        }
        if !EPISODE_TOOLS.contains(&name) {
            return Err(format!("unknown tool: {name}"));
        }
        let Some(episode) = self.current.as_mut() else {
            return Ok(failure(&format!("ERROR: no episode is running. Call {START_TOOL}.")));
        };
        // Same text as the Python harness. Errors are not flagged with isError there
        // either: the model reads "ERROR: ..." in the observation.
        let text = episode.call(name, arguments);
        if episode.is_finished() {
            let finished = self.current.take().expect("an episode is running");
            self.record(finished);
        }
        Ok(ToolOutput { text, is_error: false })
    }
}

fn failure(text: &str) -> ToolOutput {
    ToolOutput { text: text.to_string(), is_error: true }
}
