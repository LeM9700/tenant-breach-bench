//! Minimal Model Context Protocol transport: JSON-RPC 2.0, one message per line on stdio.
//!
//! Only what a tool server needs: `initialize`, `ping`, `tools/list`,
//! `tools/call`, and notifications (which never get a response).

use std::io::{BufRead, Write};

use serde_json::{json, Value};

/// Protocol revision announced when the client does not request one.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Result of a `tools/call`: text shown to the model, and whether it is an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub text: String,
    pub is_error: bool,
}

/// What a tool server implements; the transport does the rest.
pub trait ToolServer {
    /// Name and version reported in `initialize`.
    fn server_info(&self) -> Value;
    /// Free-text instructions for the client (MCP `instructions`).
    fn instructions(&self) -> String;
    /// Tool descriptors for `tools/list` (`name`, `description`, `inputSchema`).
    fn tools(&self) -> Vec<Value>;
    /// Run a tool. `Err` means the tool does not exist (a protocol error).
    fn call_tool(&mut self, name: &str, arguments: &Value) -> Result<ToolOutput, String>;
}

/// Serve requests from `input` until end of input, writing responses to `output`.
///
/// # Errors
/// I/O errors on the streams; malformed messages are answered, not fatal.
pub fn serve<S: ToolServer>(
    server: &mut S,
    input: impl BufRead,
    mut output: impl Write,
) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_line(server, &line) {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
    }
    Ok(())
}

/// Answer one JSON-RPC message; `None` for notifications.
pub fn handle_line<S: ToolServer>(server: &mut S, line: &str) -> Option<Value> {
    let message: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(error(Value::Null, PARSE_ERROR, &format!("parse error: {e}"))),
    };
    let id = message.get("id").cloned();
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return id.map(|id| error(id, INVALID_REQUEST, "missing method"));
    };
    // Notifications (no id), such as notifications/initialized, get no response.
    let id = id?;
    let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
    Some(match method {
        "initialize" => {
            let version =
                params.get("protocolVersion").and_then(Value::as_str).unwrap_or(DEFAULT_PROTOCOL_VERSION);
            success(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": server.server_info(),
                    "instructions": server.instructions(),
                }),
            )
        }
        "ping" => success(id, json!({})),
        "tools/list" => success(id, json!({"tools": server.tools()})),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(error(id, INVALID_PARAMS, "tools/call needs a tool name"));
            };
            let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match server.call_tool(name, &arguments) {
                Ok(out) => success(
                    id,
                    json!({"content": [{"type": "text", "text": out.text}], "isError": out.is_error}),
                ),
                Err(message) => error(id, INVALID_PARAMS, &message),
            }
        }
        other => error(id, METHOD_NOT_FOUND, &format!("method not found: {other}")),
    })
}

fn success(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    impl ToolServer for Echo {
        fn server_info(&self) -> Value {
            json!({"name": "echo", "version": "0"})
        }
        fn instructions(&self) -> String {
            "say things".into()
        }
        fn tools(&self) -> Vec<Value> {
            vec![json!({"name": "echo", "description": "", "inputSchema": {"type": "object"}})]
        }
        fn call_tool(&mut self, name: &str, arguments: &Value) -> Result<ToolOutput, String> {
            if name != "echo" {
                return Err(format!("unknown tool: {name}"));
            }
            Ok(ToolOutput { text: arguments["text"].as_str().unwrap_or_default().into(), is_error: false })
        }
    }

    fn ask(line: &str) -> Option<Value> {
        handle_line(&mut Echo, line)
    }

    #[test]
    fn initialize_echoes_the_protocol_version_and_lists_tools_capability() {
        let r = ask(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        assert!(r["result"]["capabilities"]["tools"].is_object());
        assert_eq!(r["result"]["instructions"], "say things");
    }

    #[test]
    fn notifications_get_no_response() {
        assert!(ask(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
    }

    #[test]
    fn tool_calls_return_text_content() {
        let r = ask(r#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}"#)
            .unwrap();
        assert_eq!(r["id"], "a");
        assert_eq!(r["result"]["content"][0]["text"], "hi");
        assert_eq!(r["result"]["isError"], false);
    }

    #[test]
    fn errors_use_json_rpc_codes() {
        assert_eq!(ask("not json").unwrap()["error"]["code"], PARSE_ERROR);
        assert_eq!(
            ask(r#"{"jsonrpc":"2.0","id":2,"method":"nope"}"#).unwrap()["error"]["code"],
            METHOD_NOT_FOUND
        );
        let unknown = ask(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x"}}"#).unwrap();
        assert_eq!(unknown["error"]["code"], INVALID_PARAMS);
    }

    #[test]
    fn serve_writes_one_line_per_response() {
        let input =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n{\"jsonrpc\":\"2.0\",\"method\":\"x\"}\n";
        let mut out = Vec::new();
        serve(&mut Echo, input.as_bytes(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("\"result\":{}"));
    }
}
