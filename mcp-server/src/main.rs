//! `tbb-mcp`: serve a tenant-breach-bench suite over MCP on stdio.

use std::io::{stdin, stdout};
use std::path::PathBuf;
use std::process::ExitCode;

use tbb_mcp::mcp::serve;
use tbb_mcp::server::TbbServer;
use tbb_mcp::suite::Suite;

const USAGE: &str = "\
Usage: tbb-mcp --suite SUITE.json [--episode K] [--out RESULTS.jsonl] [--agent NAME] [--admin-dsn DSN]

Serves the episodes of SUITE.json (written by `tbb export-suite`) over the
Model Context Protocol on stdin/stdout, one at a time and in order.

  --suite      suite file; it holds the probes and fixes: keep it from the agent
  --episode    serve only the K-th episode of the suite (1-based), for one client session per episode
  --out        results file, appended to, readable by `tbb report` (default: results/mcp.jsonl)
  --agent      label recorded with each result (default: mcp-client)
  --admin-dsn  PostgreSQL DSN allowed to create roles and databases (default: $TBB_ADMIN_DSN)";

struct Args {
    suite: PathBuf,
    episode: Option<usize>,
    out: PathBuf,
    agent: String,
    admin_dsn: String,
}

fn parse_args(mut argv: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut episode = None;
    let (mut suite, mut out, mut agent, mut dsn) =
        (None, PathBuf::from("results/mcp.jsonl"), "mcp-client".to_string(), None);
    while let Some(flag) = argv.next() {
        let mut value = || argv.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--suite" => suite = Some(PathBuf::from(value()?)),
            "--episode" => {
                let k = value()?;
                episode = Some(
                    k.parse().ok().filter(|k| *k > 0).ok_or(format!("--episode {k}: expected 1, 2, ..."))?,
                );
            }
            "--out" => out = PathBuf::from(value()?),
            "--agent" => agent = value()?,
            "--admin-dsn" => dsn = Some(value()?),
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let admin_dsn =
        dsn.or_else(|| std::env::var("TBB_ADMIN_DSN").ok()).ok_or("set --admin-dsn or TBB_ADMIN_DSN")?;
    Ok(Args { suite: suite.ok_or("--suite is required")?, episode, out, agent, admin_dsn })
}

/// Keep only the requested episode, if any.
fn select(mut suite: Suite, episode: Option<usize>) -> Result<Suite, String> {
    if let Some(k) = episode {
        let total = suite.episodes.len();
        let spec =
            suite.episodes.get(k - 1).cloned().ok_or(format!("--episode {k}: the suite has {total}"))?;
        suite.episodes = vec![spec];
    }
    Ok(suite)
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            if !message.is_empty() {
                eprintln!("tbb-mcp: {message}\n");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let suite = match Suite::load(&args.suite).and_then(|s| select(s, args.episode)) {
        Ok(suite) => suite,
        Err(message) => {
            eprintln!("tbb-mcp: {message}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "tbb-mcp: {} episode(s), benchmark {}, results appended to {}",
        suite.episodes.len(),
        suite.benchmark_version,
        args.out.display()
    );
    let mut server = TbbServer::new(suite, args.admin_dsn, Some(args.out), args.agent);
    let served = serve(&mut server, stdin().lock(), stdout().lock());
    server.close("the client ended the session without calling finish");
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tbb-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
