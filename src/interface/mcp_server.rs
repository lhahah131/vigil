use std::io::{self, BufRead, Write};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::core::case_vault::CaseVault;
use crate::core::config::AppConfig;

use super::mcp_handlers::dispatch_tool_call;

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

pub fn run_stdio_server(config: &AppConfig, vault: &CaseVault) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_result in stdin.lock().lines() {
        let line = line_result?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle_jsonrpc_line(config, vault, &line) {
            writeln!(stdout, "{reply}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

pub fn handle_jsonrpc_line(config: &AppConfig, vault: &CaseVault, line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(req) => req,
        Err(err) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {err}") }
                })
                .to_string(),
            );
        }
    };

    let id = req.id?;
    let result = match req.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => Ok(dispatch_tool_call(config, vault, req.params)),
        _ => Err((-32601, format!("method not found: {}", req.method))),
    };

    let response = match result {
        Ok(payload) => json!({ "jsonrpc": "2.0", "id": id, "result": payload }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    };
    Some(response.to_string())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "session_handshake",
            "description": "Start a role session and detect external forensic tool capabilities.",
            "inputSchema": {
                "type": "object",
                "required": ["role"],
                "properties": {
                    "role": { "type": "string", "enum": ["manager", "log_surgeon", "code_surgeon", "os_surgeon"] },
                    "case_id": { "type": "string" }
                }
            }
        },
        {
            "name": "mesh_ping",
            "description": "Verify communication between roles and record mesh_ack.",
            "inputSchema": {
                "type": "object",
                "required": ["from_role", "to_role"],
                "properties": {
                    "from_role": { "type": "string" },
                    "to_role": { "type": "string" },
                    "case_id": { "type": "string" }
                }
            }
        },
        {
            "name": "init_case",
            "description": "Initialize case state, hash source archive, and extract safely.",
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "archive_path"],
                "properties": {
                    "case_id": { "type": "string" },
                    "archive_path": { "type": "string" },
                    "mode": { "type": "string", "enum": ["auto", "manual"] }
                }
            }
        },
        {
            "name": "advance_phase",
            "description": "Advance case investigation phase (Manager only).",
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "role", "next_phase"],
                "properties": {
                    "case_id": { "type": "string" },
                    "role": { "type": "string" },
                    "next_phase": { "type": "string", "enum": ["triage", "deep_dive", "synthesis"] }
                }
            }
        },
        {
            "name": "run_triage_scan",
            "description": "Run initial forensic scan for log_surgeon, code_surgeon, or os_surgeon.",
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "target_role"],
                "properties": {
                    "case_id": { "type": "string" },
                    "target_role": { "type": "string", "enum": ["log_surgeon", "code_surgeon", "os_surgeon"] },
                    "subpath": { "type": "string" }
                }
            }
        },
        {
            "name": "deep_inspect",
            "description": "Perform targeted inspection anchored to an existing finding ID.",
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "role", "ref_finding_id", "action"],
                "properties": {
                    "case_id": { "type": "string" },
                    "role": { "type": "string" },
                    "ref_finding_id": { "type": "string" },
                    "action": { "type": "string", "description": "e.g. yara_scan, fls_list, icat_extract, vol_pslist, vol_netscan, vol_bash, strings, objdump, r2ghidra, or read" },
                    "target_path": { "type": "string" }
                }
            }
        },
        {
            "name": "get_delta_findings",
            "description": "Retrieve unseen findings and mark delivered items as seen.",
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "role"],
                "properties": {
                    "case_id": { "type": "string" },
                    "role": { "type": "string" },
                    "max_items": { "type": "integer", "minimum": 1 }
                }
            }
        },
        {
            "name": "export_utc_timeline",
            "description": "Export sorted UTC timeline in json or csv format.",
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "format"],
                "properties": {
                    "case_id": { "type": "string" },
                    "format": { "type": "string", "enum": ["json", "csv"] }
                }
            }
        },
        {
            "name": "install_tool",
            "description": "Check flat per-tool status ([OK]/[MISSING]) when 'tool' is omitted or 'status', or install a single allowlisted tool from scripts/install-tools.sh (yara, fls, icat, vol, strings, objdump, r2, binwalk, tesseract, pdftotext, tshark, sqlite3). Only call after evidence indicates that specific tool is needed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool": { "type": "string", "description": "Single tool name from scripts/install-tools.sh, or omit/'status' for status-only check." }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_all_mcp_tools_and_handles_initialize() {
        let config = AppConfig::default();
        let vault = CaseVault::new(std::env::temp_dir().join("vps-forensic-mcp-unused"));

        let init_resp = handle_jsonrpc_line(
            &config,
            &vault,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        assert!(init_resp.contains(PROTOCOL_VERSION));

        let list_resp = handle_jsonrpc_line(
            &config,
            &vault,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&list_resp).unwrap();
        let tools = parsed["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "run_triage_scan"));
        assert!(tools.iter().any(|t| t["name"] == "export_utc_timeline"));
        assert!(tools.iter().any(|t| t["name"] == "install_tool"));
    }

    #[test]
    fn handshake_returns_capabilities_report() {
        let config = AppConfig::default();
        let vault = CaseVault::new(std::env::temp_dir().join("vps-forensic-mcp-unused"));
        let resp = handle_jsonrpc_line(
            &config,
            &vault,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_handshake","arguments":{"role":"manager"}}}"#,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed["result"]["isError"], false);
        let text = parsed["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("capabilities"));
        assert!(text.contains("status_summary"));
    }

    #[test]
    fn install_tool_status_and_allowlist_rejection() {
        let config = AppConfig::default();
        let vault = CaseVault::new(std::env::temp_dir().join("vps-forensic-mcp-unused"));

        let status_resp = handle_jsonrpc_line(
            &config,
            &vault,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"install_tool","arguments":{}}}"#,
        )
        .unwrap();
        let parsed_status: Value = serde_json::from_str(&status_resp).unwrap();
        assert_eq!(parsed_status["result"]["isError"], false);
        let status_text = parsed_status["result"]["content"][0]["text"].as_str().unwrap();
        assert!(status_text.contains("status_lines"), "{status_text}");
        assert!(status_text.contains("binwalk"), "{status_text}");

        let bad_resp = handle_jsonrpc_line(
            &config,
            &vault,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"install_tool","arguments":{"tool":"unknown_xyz"}}}"#,
        )
        .unwrap();
        let parsed_bad: Value = serde_json::from_str(&bad_resp).unwrap();
        assert_eq!(parsed_bad["result"]["isError"], true);
        let bad_text = parsed_bad["result"]["content"][0]["text"].as_str().unwrap();
        assert!(bad_text.contains("INVALID_PARAMS"), "{bad_text}");
    }
}
