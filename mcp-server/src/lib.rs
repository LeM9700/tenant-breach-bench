//! MCP server for tenant-breach-bench.
//!
//! The Python package stays the single source of truth for scenarios: it
//! exports a suite file (`tbb export-suite`) holding each episode's setup SQL,
//! probes and reference fix, plus what the agent is shown. This crate loads
//! that suite and serves episodes over the Model Context Protocol (JSON-RPC
//! 2.0 on stdio), with the same sandbox, limits, observations and verifier as
//! the Python harness. Finished episodes are appended to a JSONL file in the
//! Python results format, so `tbb report`, `tbb analyze` and `tbb audit-sql`
//! read them unchanged.

pub mod episode;
pub mod guard;
pub mod mcp;
pub mod sandbox;
pub mod server;
pub mod suite;
pub mod verifier;
