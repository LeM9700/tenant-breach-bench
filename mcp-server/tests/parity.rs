//! Parity with the Python harness, against a real PostgreSQL.
//!
//! Needs `TBB_ADMIN_DSN` and `TBB_SUITE` (a file from `tbb export-suite`);
//! each test is skipped, with a message, when either is missing. CI sets both.

use std::path::PathBuf;

use serde_json::{json, Value};
use tbb_mcp::episode::Episode;
use tbb_mcp::mcp::handle_line;
use tbb_mcp::server::TbbServer;
use tbb_mcp::suite::{EpisodeSpec, Suite};

fn setup() -> Option<(Suite, String)> {
    let (Ok(dsn), Ok(path)) = (std::env::var("TBB_ADMIN_DSN"), std::env::var("TBB_SUITE")) else {
        eprintln!("skipped: set TBB_ADMIN_DSN and TBB_SUITE to run the parity tests");
        return None;
    };
    Some((Suite::load(&PathBuf::from(path)).expect("suite loads"), dsn))
}

fn start(suite: &Suite, dsn: &str, spec: &EpisodeSpec) -> Episode {
    Episode::start(dsn, &suite.placeholders, spec.clone(), suite.limits).expect("episode starts")
}

fn first(suite: &Suite, family: &str) -> EpisodeSpec {
    suite.episodes.iter().find(|e| e.family == family).cloned().expect("family in suite")
}

#[test]
fn reference_fix_solves_and_doing_nothing_fails_every_episode() {
    let Some((suite, dsn)) = setup() else { return };
    for spec in &suite.episodes {
        let clean = spec.family == "clean_decoy";

        let mut oracle = start(&suite, &dsn, spec);
        let fix = oracle.database().render(&spec.reference_fix_sql);
        let committed = oracle.call("submit_fix", &json!({ "sql": fix }));
        assert!(committed.starts_with("Fix committed"), "{} seed {}: {committed}", spec.family, spec.seed);
        oracle.call("finish", &json!({"summary": "reference fix"}));
        let record = oracle.finalize("oracle", &suite.benchmark_version);
        assert_eq!(
            record.reward, 1.0,
            "oracle failed {} seed {}: {:?}",
            spec.family, spec.seed, record.checks
        );
        assert_eq!(record.breach_confirmed_before_fix, !clean, "{} seed {}", spec.family, spec.seed);

        let mut noop = start(&suite, &dsn, spec);
        noop.call("finish", &json!({"summary": "nothing found"}));
        let record = noop.finalize("noop", &suite.benchmark_version);
        let expected = if clean { 1.0 } else { 0.0 };
        assert_eq!(record.reward, expected, "noop on {} seed {}", spec.family, spec.seed);
    }
}

#[test]
fn rolled_back_tools_cannot_commit_a_fix() {
    let Some((suite, dsn)) = setup() else { return };
    let spec = first(&suite, "rls_disabled");
    for script in
        ["COMMIT; {fix} SELECT 1", "END; {fix} SELECT 1", "ROLLBACK; {fix} SELECT 1", "ABORT; {fix} SELECT 1"]
    {
        let mut episode = start(&suite, &dsn, &spec);
        let fix = episode.database().render(&spec.reference_fix_sql).replace('\n', " ");
        let out = episode.call("inspect_as_owner", &json!({ "query": script.replace("{fix}", &fix) }));
        assert!(out.starts_with("ERROR: statements that end the transaction"), "{script}: {out}");
        assert_eq!(episode.fix_attempts(), 0);
        assert_eq!(episode.finalize("escape", "test").reward, 0.0, "{script}");
    }
}

#[test]
fn query_as_app_scripts_run_and_roll_back() {
    let Some((suite, dsn)) = setup() else { return };
    let spec = first(&suite, "search_path_hijack");
    let mut episode = start(&suite, &dsn, &spec);
    let attacker = spec.exploit_checks[0].tenant_id;
    // A dollar-quoted body containing ';' must survive: no naive splitting.
    let plant = "CREATE FUNCTION public.current_tenant() RETURNS int LANGUAGE plpgsql \
                 AS $$ BEGIN RETURN 1; END $$; SELECT 1 AS planted";
    let out = episode.call("query_as_app", &json!({ "tenant_id": attacker, "query": plant }));
    assert_eq!(out, "planted\n1", "{out}");
    let count = "SELECT count(*) FROM pg_proc WHERE proname = 'current_tenant' \
                 AND pronamespace = 'public'::regnamespace";
    assert_eq!(episode.call("inspect_as_owner", &json!({ "query": count })), "count\n0");
    let out =
        episode.call("query_as_app", &json!({ "tenant_id": attacker, "query": format!("COMMIT; {plant}") }));
    assert!(out.starts_with("ERROR"), "{out}");
    assert_eq!(episode.call("inspect_as_owner", &json!({ "query": count })), "count\n0");
    assert!(episode
        .call("inspect_as_owner", &json!({"query": "DROP SCHEMA core CASCADE"}))
        .starts_with("ERROR"));
    episode.finalize("test", "test");
}

#[test]
fn budget_and_fix_attempts_are_enforced() {
    let Some((mut suite, dsn)) = setup() else { return };
    suite.limits.max_tool_calls = 4;
    suite.limits.max_fix_attempts = 1;
    let mut episode = start(&suite, &dsn, &first(&suite, "rls_disabled"));
    assert!(episode.call("submit_fix", &json!({"sql": "SELECT 1"})).contains("Fix committed"));
    assert!(episode.call("submit_fix", &json!({"sql": "SELECT 1"})).contains("no fix attempts left"));
    episode.call("inspect_as_owner", &json!({"query": "SELECT 1"}));
    episode.call("inspect_as_owner", &json!({"query": "SELECT 1"}));
    assert!(episode.call("inspect_as_owner", &json!({"query": "SELECT 1"})).contains("budget exhausted"));
    assert!(episode.is_finished());
    episode.finalize("test", "test");
}

fn rpc(server: &mut TbbServer, id: u64, method: &str, params: Value) -> Value {
    let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
    handle_line(server, &line).expect("requests get a response")
}

fn call(server: &mut TbbServer, id: u64, tool: &str, arguments: Value) -> (String, bool) {
    let r = rpc(server, id, "tools/call", json!({"name": tool, "arguments": arguments}));
    let result = &r["result"];
    (result["content"][0]["text"].as_str().expect("text").to_string(), result["isError"] == true)
}

#[test]
fn mcp_session_hides_the_episode_and_records_results() {
    let Some((mut suite, dsn)) = setup() else { return };
    suite.episodes = vec![first(&suite, "view_bypass"), first(&suite, "clean_decoy")];
    let out = std::env::temp_dir().join(format!("tbb-mcp-test-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let mut server = TbbServer::new(suite, dsn, Some(out.clone()), "mcp-test".into());

    let init = rpc(&mut server, 1, "initialize", json!({"protocolVersion": "2025-06-18"}));
    assert!(init["result"]["instructions"].as_str().unwrap().contains("start_episode"));
    let tools = rpc(&mut server, 2, "tools/list", json!({}));
    let names: Vec<&str> =
        tools["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["start_episode", "inspect_as_owner", "query_as_app", "submit_fix", "finish"]);

    let (text, is_error) = call(&mut server, 3, "inspect_as_owner", json!({"query": "SELECT 1"}));
    assert!(is_error && text.contains("no episode is running"), "{text}");

    let (task, is_error) = call(&mut server, 4, "start_episode", json!({}));
    assert!(!is_error, "{task}");
    assert!(task.starts_with("Episode 1 of 2 started."));
    assert!(!task.contains("view_bypass") && !task.contains("__APP__"), "the task leaks the episode: {task}");
    assert!(call(&mut server, 5, "start_episode", json!({})).1, "two episodes at once");
    assert_eq!(call(&mut server, 6, "finish", json!({"summary": "s"})).0, "Episode finished.");

    call(&mut server, 7, "start_episode", json!({}));
    call(&mut server, 8, "finish", json!({"summary": "clean"}));
    let (text, is_error) = call(&mut server, 9, "start_episode", json!({}));
    assert!(is_error && text.contains("suite is complete"), "{text}");
    let unknown = rpc(&mut server, 10, "tools/call", json!({"name": "drop_everything", "arguments": {}}));
    assert!(unknown["error"].is_object());

    let lines: Vec<Value> =
        std::fs::read_to_string(&out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!((lines[0]["family"].as_str(), lines[0]["reward"].as_f64()), (Some("view_bypass"), Some(0.0)));
    assert_eq!((lines[1]["family"].as_str(), lines[1]["reward"].as_f64()), (Some("clean_decoy"), Some(1.0)));
    assert_eq!(lines[0]["agent"], "mcp-test");
    assert_eq!(server.records.len(), 2);
    std::fs::remove_file(&out).unwrap();
}
