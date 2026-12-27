use serde::Serialize;
use serde_json::{json, Value};
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct ClassifiedEdge {
    pub dst_key: String,
    pub edge_type: String,
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassificationResult {
    pub asset_type: String,
    pub law25_flags: Vec<String>,
    pub edges: Vec<ClassifiedEdge>,
    pub snippet: String,
    pub metadata: Value,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "target",
    "__pycache__",
    ".next",
    "dist",
    "build",
    ".cargo",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".yarn",
    "cache",
    "code cache",
    "gpucache",
    "crashpad",
    "temp",
    "tmp",
];

pub fn should_skip_dir(dir_name: &str) -> bool {
    let lower = dir_name.to_ascii_lowercase();
    SKIP_DIRS.iter().any(|&s| s == lower)
}

/// Deterministic-first classifier per Stage 2 specification.
/// Returns `Some(ClassificationResult)` if the file is a governable AI/dev asset, or `None` to ignore.
pub fn classify_path(path: &Path) -> Option<ClassificationResult> {
    let name = path.file_name()?.to_string_lossy();
    let lower = name.to_ascii_lowercase();
    let path_str = path.to_string_lossy();
    let path_lower = path_str.to_ascii_lowercase();

    let asset_type = if lower == "skill.md" || lower.ends_with(".skill.md") {
        "skill"
    } else if matches!(
        lower.as_str(),
        "agents.md"
            | "claude.md"
            | "gemini.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | ".roorules"
            | "copilot-instructions.md"
    ) || lower.ends_with(".mdc")
        || lower.ends_with(".instructions.md")
    {
        "agent_rule"
    } else if lower.ends_with(".prompt.md")
        || lower.ends_with(".system.md")
        || lower.ends_with(".persona.md")
        || lower.ends_with(".prompty")
        || lower == "modelfile"
        || lower == "persona.json"
        || lower == "system_prompt.txt"
        || (lower == "prompt.txt" && has_prompt_content_signal(path))
    {
        "prompt"
    } else if matches!(
        lower.as_str(),
        "mcp.json" | ".mcp.json" | "claude_desktop_config.json" | "cline_mcp_settings.json"
    ) {
        "mcp_config"
    } else if matches!(lower.as_str(), "agents.yaml" | "tasks.yaml" | "langgraph.json")
        || lower.ends_with(".workflow.yml")
        || lower.ends_with(".workflow.yaml")
        || lower.ends_with(".pipeline.yaml")
        || lower.ends_with(".pipeline.json")
        || lower.ends_with(".dsl")
        || (path_lower.contains("\\.github\\workflows\\")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml")))
    {
        "workflow"
    } else if lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3") {
        if is_sqlite_file(path) {
            "database"
        } else {
            return None;
        }
    } else if lower.ends_with(".md")
        && (lower.contains("veklom") || lower.contains("switchboard") || lower.contains("law25") || lower.contains("law-25"))
    {
        "sovereign_spec"
    } else {
        return None;
    };

    let mut law25_flags = Vec::new();
    let mut edges = Vec::new();
    let mut snippet = String::new();
    let mut meta = serde_json::Map::new();
    meta.insert("filename".to_string(), json!(name.as_ref()));

    // Infer parent project folder edge
    if let Some(project_name) = infer_project_name(path) {
        meta.insert("project".to_string(), json!(project_name));
        edges.push(ClassifiedEdge {
            dst_key: format!("project:{}", project_name),
            edge_type: "belongs_to_project".to_string(),
            metadata: json!({ "project": project_name }),
        });
    }

    // Read first 32 KB for deterministic text/JSON inspection (skip binary SQLite files)
    if asset_type != "database" {
        if let Some(content) = read_text_head(path, 32 * 1024) {
            let content_lower = content.to_ascii_lowercase();
            snippet = content
                .chars()
                .take(400)
                .collect::<String>()
                .replace(['\r', '\n'], " ");

            // Law 25 Section 3.3 / 12.1 PII / automated decision markers
            if content_lower.contains("law 25")
                || content_lower.contains("loi 25")
                || content_lower.contains("pii")
                || content_lower.contains("personal information")
                || content_lower.contains("renseignements personnels")
            {
                law25_flags.push("LAW25_S3_3_PII_OR_PIA_SCOPE".to_string());
                edges.push(ClassifiedEdge {
                    dst_key: "policy:quebec-law-25".to_string(),
                    edge_type: "governed_by_policy".to_string(),
                    metadata: json!({ "section": "3.3/12.1" }),
                });
            }

            // Inspect MCP config JSON for server names and Section 17 cross-border endpoints
            if asset_type == "mcp_config" {
                law25_flags.push("LAW25_S3_3_SHADOW_AI_MCP_CONFIG".to_string());
                if let Ok(parsed) = serde_json::from_str::<Value>(&content) {
                    let servers = parsed
                        .get("mcpServers")
                        .or_else(|| parsed.get("servers"))
                        .or_else(|| parsed.get("context_servers"));
                    if let Some(obj) = servers.and_then(|v| v.as_object()) {
                        let server_names: Vec<String> = obj.keys().cloned().collect();
                        meta.insert("mcp_servers".to_string(), json!(server_names));
                        for (srv_name, srv_cfg) in obj {
                            edges.push(ClassifiedEdge {
                                dst_key: format!("mcp_server:{}", srv_name),
                                edge_type: "references_mcp".to_string(),
                                metadata: json!({ "server": srv_name }),
                            });
                            let cfg_str = srv_cfg.to_string().to_ascii_lowercase();
                            if (cfg_str.contains("https://") || cfg_str.contains("http://"))
                                && !cfg_str.contains("localhost")
                                && !cfg_str.contains("127.0.0.1")
                                && !cfg_str.contains(".ca/")
                            {
                                if !law25_flags
                                    .iter()
                                    .any(|f| f == "LAW25_S17_EXTERNAL_REMOTE_ENDPOINT")
                                {
                                    law25_flags
                                        .push("LAW25_S17_EXTERNAL_REMOTE_ENDPOINT".to_string());
                                }
                                edges.push(ClassifiedEdge {
                                    dst_key: format!("remote_endpoint:{}", srv_name),
                                    edge_type: "exposes_remote_endpoint".to_string(),
                                    metadata: json!({ "server": srv_name, "law25_section": "17" }),
                                });
                            }
                        }
                    }
                }
            }
        }
    } else {
        snippet = format!("SQLite 3 database ({})", name);
    }

    Some(ClassificationResult {
        asset_type: asset_type.to_string(),
        law25_flags,
        edges,
        snippet,
        metadata: Value::Object(meta),
    })
}

fn is_sqlite_file(path: &Path) -> bool {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 16];
    match f.read_exact(&mut magic) {
        Ok(_) => &magic == b"SQLite format 3\0",
        Err(_) => false,
    }
}

fn has_prompt_content_signal(path: &Path) -> bool {
    let Some(head) = read_text_head(path, 4096) else {
        return false;
    };
    let low = head.to_ascii_lowercase();
    low.contains("you are")
        || low.contains("system prompt")
        || low.contains("assistant")
        || low.contains("instructions")
        || low.contains("role:")
        || low.contains("bench_class")
}

fn read_text_head(path: &Path, max_bytes: usize) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; max_bytes];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn infer_project_name(path: &Path) -> Option<String> {
    let components: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    for (idx, comp) in components.iter().enumerate() {
        let low = comp.to_ascii_lowercase();
        if (low == "projects" || low == "repos" || low == "scratch" || low == "plugins" || low == "skills")
            && idx + 1 < components.len().saturating_sub(1)
        {
            return Some(components[idx + 1].clone());
        }
    }
    path.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_classify_mcp_config_flags_law25_s17() {
        let dir = std::env::temp_dir().join("veklomd_test_cls");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("mcp.json");
        let mut f = File::create(&p).unwrap();
        writeln!(
            f,
            r#"{{"mcpServers":{{"cloud-api":{{"url":"https://api.example.com/mcp"}}}}}}"#
        )
        .unwrap();

        let res = classify_path(&p).expect("should classify mcp.json");
        assert_eq!(res.asset_type, "mcp_config");
        assert!(res
            .law25_flags
            .contains(&"LAW25_S17_EXTERNAL_REMOTE_ENDPOINT".to_string()));
        assert!(res.edges.iter().any(|e| e.edge_type == "references_mcp"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
