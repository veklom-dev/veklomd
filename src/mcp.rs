use crate::ai;
use crate::cappo;
use crate::db::SovereignDb;
use crate::win32::{memory, ntfs, ports};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

/// Runs a read-only local MCP server (JSON-RPC 2.0 over stdio) exposing VEKLOM's
/// verified asset graph, Invariant 5 lineage verifier, and Quebec Law 25 auditor.
pub fn run_stdio_server(db_path: &Path, cborlog_path: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                let _ = writeln!(stdout, "{}", err_resp);
                let _ = stdout.flush();
                continue;
            }
        };

        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

        // Notifications (no id) do not receive responses
        if req.get("id").is_none() {
            continue;
        }

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "veklomd",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(json!({}));
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                match dispatch_tool(name, &args, db_path, cborlog_path) {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }]
                        }
                    }),
                    Err(msg) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": msg }]
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {}", method) }
            }),
        };

        writeln!(stdout, "{}", response).map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn tool_definitions() -> Value {
    let ro_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    json!([
        {
            "name": "veklom_query_assets",
            "description": "Query the sovereign VEKLOM SQLite/FTS5 asset registry by full-text search terms and/or asset type.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "query": { "type": "string", "description": "Optional FTS5 search query" },
                    "asset_type": {
                        "type": "string",
                        "enum": ["skill", "agent_rule", "prompt", "mcp_config", "workflow", "database", "sovereign_spec"]
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 25 }
                }
            }
        },
        {
            "name": "veklom_verify_lineage",
            "description": "Recompute Invariant 5 SHA-256 State Root Lineage across GnomLedger, verify .cborlog CRC-32C frames, and optionally verify live BLAKE3 hashes on disk.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "check_disk": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "veklom_audit_law25",
            "description": "Audit Quebec Law 25 posture (Section 3.3 Shadow AI inventory, Section 17 external MCP endpoints, Section 12.1 ledger traceability, and live network-exposed ports).",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "include_ports": { "type": "boolean", "default": true }
                }
            }
        },
        {
            "name": "veklom_status",
            "description": "Return real-time VEKLOM daemon health, SQLite asset stats, ActiveCore live-RAM admission gate, Win32 NTFS USN Journal status, and TPM 2.0 CNG readiness.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        {
            "name": "veklom_hybrid_search",
            "description": "Hybrid Reciprocal Rank Fusion (RRF) search combining SQLite FTS5 BM25 lexical hits with disk-backed provenance-stamped vectors.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["query"],
                "properties": {
                    "query": { "type": "string", "minLength": 1 },
                    "asset_type": {
                        "type": "string",
                        "enum": ["skill", "agent_rule", "prompt", "mcp_config", "workflow", "database", "sovereign_spec"]
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 15 }
                }
            }
        },
        {
            "name": "veklom_find_duplicates",
            "description": "Group identical BLAKE3 content hashes across distinct NTFS File IDs to surface duplicate asset sprawl.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        },
        {
            "name": "veklom_evaluate_lease",
            "description": "Local asset diagnostics only. Always denies execution. No lease is issued.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1 }
                }
            }
        },
        {
            "name": "veklom_local_models",
            "description": "List local Ollama models on 127.0.0.1:11434 with 16 GB RAM 4B Q4 ceiling classification and live ActiveCore memory gate status.",
            "annotations": ro_annotations,
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        }
    ])
}

fn dispatch_tool(
    name: &str,
    args: &Value,
    db_path: &Path,
    cborlog_path: &Path,
) -> Result<Value, String> {
    let db = SovereignDb::open(db_path)?;
    match name {
        "veklom_query_assets" => {
            let query = args.get("query").and_then(|v| v.as_str());
            let asset_type = args.get("asset_type").and_then(|v| v.as_str());
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(25)
                .min(200) as usize;
            let assets = db.query_assets(query, asset_type, limit)?;
            Ok(json!({ "count": assets.len(), "assets": assets }))
        }
        "veklom_verify_lineage" => {
            let check_disk = args
                .get("check_disk")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let report = db.verify_ledger(cborlog_path, check_disk)?;
            Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
        }
        "veklom_audit_law25" => {
            let include_ports = args
                .get("include_ports")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let flagged = db.law25_flagged()?;
            let stats = db.stats()?;
            let exposed_ports = if include_ports {
                ports::snapshot_listening_ports()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| p.exposure == "network_exposed")
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            Ok(json!({
                "law25_compliance_summary": {
                    "section_3_3_total_governed_assets": stats.total_assets,
                    "section_3_3_flagged_assets": flagged.len(),
                    "section_12_1_ledger_events": stats.total_ledger_events,
                    "section_12_1_latest_state_root": stats.latest_state_root,
                    "network_exposed_listening_ports": exposed_ports.len()
                },
                "flagged_assets": flagged,
                "network_exposed_ports": exposed_ports
            }))
        }
        "veklom_status" => {
            let stats = db.stats()?;
            let mem = memory::probe_memory_gate();
            let tpm = ntfs::probe_tpm_cng();
            let usn = ntfs::read_unprivileged_usn_probe('C', 0);
            Ok(json!({
                "db_stats": stats,
                "memory_gate": mem,
                "tpm_cng": tpm,
                "usn_unprivileged": usn
            }))
        }
        "veklom_hybrid_search" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required argument: query".to_string())?;
            let asset_type = args.get("asset_type").and_then(|v| v.as_str());
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(15)
                .min(100) as usize;
            let mem = memory::probe_memory_gate();
            let hits = db.hybrid_query_rrf(query, asset_type, limit)?;
            Ok(json!({
                "memory_gate": mem,
                "count": hits.len(),
                "hits": hits
            }))
        }
        "veklom_find_duplicates" => {
            let groups = db.find_duplicates()?;
            let total_reclaimable: i64 = groups.iter().map(|g| g.reclaimable_bytes).sum();
            Ok(json!({
                "duplicate_groups": groups.len(),
                "total_reclaimable_bytes": total_reclaimable,
                "groups": groups
            }))
        }
        "veklom_evaluate_lease" => {
            let path_str = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required argument: path".to_string())?;
            if args.as_object().map(|obj| obj.len()) != Some(1) || path_str.trim().is_empty() {
                return Err("Expected only a nonempty path. Policy overrides are prohibited.".into());
            }
            let receipt = cappo::evaluate_cappo_lease(&db, cborlog_path, Path::new(path_str), false)?;
            Ok(serde_json::to_value(receipt).map_err(|e| e.to_string())?)
        }
        "veklom_local_models" => {
            let mem = memory::probe_memory_gate();
            let models = ai::list_local_models().unwrap_or_default();
            Ok(json!({
                "memory_gate": mem,
                "local_models": models
            }))
        }
        _ => Err(format!("Unknown tool: {}", name)),
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[test]
    fn registered_skill_never_grants_permission_and_mcp_rejects_overrides() {
        let root = std::env::temp_dir().join(format!("veklom-check-{}", uuid::Uuid::new_v4()));
        let skills = root.join("skills").join("sample");
        std::fs::create_dir_all(&skills).unwrap();
        let skill = skills.join("SKILL.md");
        std::fs::write(&skill, "---\nname: sample\ndescription: fixture\n---\n# Sample").unwrap();
        let db_path = root.join("test.db");
        let log = root.join("test.cborlog");
        let mut db = SovereignDb::open(&db_path).unwrap();
        crate::scanner::scan_directory(&skills, Some(&mut db), Some(&log), false).unwrap();
        let path = db.query_assets(None, None, 1).unwrap().remove(0).path;
        drop(db);
        let check = |args| dispatch_tool("veklom_evaluate_lease", &args, &db_path, &log);
        let result = check(json!({"path": path})).unwrap();
        assert_eq!(result["local_checks_passed"], true, "{result}");
        assert_eq!(result["authority_state"], "OutcomeUnknown");
        assert_eq!(result["decision"], "Deny");
        assert_eq!(result["execution_authorized"], false);
        assert_eq!(result["ttl_seconds"], 0);
        assert_eq!(result.get("lease_id"), Some(&Value::Null));
        assert!(check(json!({"path": path, "allow_external_s17": true})).is_err());
        assert!(check(json!({"path": " "})).is_err());
        std::fs::write(&skill, "changed").unwrap();
        let changed = check(json!({"path": path})).unwrap();
        assert_eq!(changed["local_checks_passed"], false);
        assert_eq!(changed["authority_state"], "Denied");
        assert_eq!(changed["decision"], "Deny");
        std::fs::remove_dir_all(root).unwrap();
    }
}
