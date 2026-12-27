use crate::win32::memory;
use serde::Serialize;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const OLLAMA_ADDR: &str = "127.0.0.1:11434";
const MAX_SLM_SIZE_BYTES: u64 = 4_500_000_000; // Strictly enforce 4B Q4 ceiling on 16 GB RAM

#[derive(Debug, Clone, Serialize)]
pub struct LocalModelInfo {
    pub name: String,
    pub size_mb: f64,
    pub parameter_size: String,
    pub quantization: String,
    pub within_16gb_ceiling: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GatedSlmResponse {
    pub executed: bool,
    pub model: String,
    pub ram_gate_tier: memory::AiAdmissionTier,
    pub avail_phys_gb: f64,
    pub output: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GatedEmbedResponse {
    pub executed: bool,
    pub model: String,
    pub dimension: usize,
    pub ram_gate_tier: memory::AiAdmissionTier,
    pub vector: Option<Vec<f32>>,
    pub reason: String,
}

fn http_request(method: &str, path: &str, body: Option<&str>, timeout_secs: u64) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(
        &OLLAMA_ADDR.parse().map_err(|e| format!("{}", e))?,
        Duration::from_secs(3),
    )
    .map_err(|e| format!("Local Ollama unreachable at {}: {}", OLLAMA_ADDR, e))?;

    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = if let Some(b) = body {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method,
            path,
            OLLAMA_ADDR,
            b.len(),
            b
        )
    } else {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            method, path, OLLAMA_ADDR
        )
    };

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP write failed: {}", e))?;

    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("HTTP read failed: {}", e))?;

    let resp_str = String::from_utf8_lossy(&resp_bytes).into_owned();
    let (_, body_part) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from Ollama".to_string())?;
    Ok(body_part.trim().to_string())
}

/// Lists models hosted on local Ollama (`127.0.0.1:11434`) with zero cloud egress,
/// flagging models that exceed the 16 GB ProBook G8 4B Q4 safety ceiling (e.g. qwen2.5:14b).
pub fn list_local_models() -> Result<Vec<LocalModelInfo>, String> {
    let raw = http_request("GET", "/api/tags", None, 5)?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("JSON parse error: {}", e))?;
    let mut out = Vec::new();
    if let Some(arr) = v.get("models").and_then(|m| m.as_array()) {
        for item in arr {
            let name = item.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let size = item.get("size").and_then(|x| x.as_u64()).unwrap_or(0);
            let details = item.get("details");
            let params = details
                .and_then(|d| d.get("parameter_size"))
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_string();
            let quant = details
                .and_then(|d| d.get("quantization_level"))
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_string();
            out.push(LocalModelInfo {
                name,
                size_mb: ((size as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0,
                parameter_size: params,
                quantization: quant,
                within_16gb_ceiling: size <= MAX_SLM_SIZE_BYTES,
            });
        }
    }
    Ok(out)
}

/// Invokes a local 3B-4B Q4 SLM (default: `veklom-sec:latest`) strictly behind:
/// 1. ActiveCore `GlobalMemoryStatusEx` RAM admission gate (`allow_slm_3b == true`, >= 3.5 GB free)
/// 2. 4B Q4 size ceiling check (blocks 7B-14B models on 16 GB RAM)
/// 3. `keep_alive: "60s"` auto-unload hygiene so idle RAM drops back to ~190 MB.
pub fn gated_slm_law25_review(model: &str, prompt: &str) -> GatedSlmResponse {
    let gate = memory::probe_memory_gate();
    if !gate.allow_slm_3b {
        return GatedSlmResponse {
            executed: false,
            model: model.to_string(),
            ram_gate_tier: gate.admission_tier,
            avail_phys_gb: gate.avail_phys_gb,
            output: None,
            reason: format!("BLOCKED_BY_RAM_GATE: {}", gate.reason),
        };
    }

    if let Ok(models) = list_local_models() {
        if let Some(m) = models.iter().find(|m| m.name == model) {
            if !m.within_16gb_ceiling {
                return GatedSlmResponse {
                    executed: false,
                    model: model.to_string(),
                    ram_gate_tier: gate.admission_tier,
                    avail_phys_gb: gate.avail_phys_gb,
                    output: None,
                    reason: format!(
                        "BLOCKED_BY_4B_CEILING: {} is {:.1} MB ({}), exceeding the 16 GB RAM safe ceiling",
                        m.name, m.size_mb, m.parameter_size
                    ),
                };
            }
        }
    }

    let payload = json!({
        "model": model,
        "prompt": prompt,
        "stream": false,
        "keep_alive": "60s",
        "options": { "num_predict": 120, "temperature": 0.0 }
    });

    match http_request("POST", "/api/generate", Some(&payload.to_string()), 30) {
        Ok(raw) => {
            let text = serde_json::from_str::<Value>(&raw)
                .ok()
                .and_then(|v| v.get("response").and_then(|r| r.as_str()).map(|s| s.to_string()))
                .unwrap_or(raw);
            GatedSlmResponse {
                executed: true,
                model: model.to_string(),
                ram_gate_tier: gate.admission_tier,
                avail_phys_gb: gate.avail_phys_gb,
                output: Some(text),
                reason: "Executed locally on 127.0.0.1:11434 with keep_alive=60s (zero cloud egress)".to_string(),
            }
        }
        Err(e) => GatedSlmResponse {
            executed: false,
            model: model.to_string(),
            ram_gate_tier: gate.admission_tier,
            avail_phys_gb: gate.avail_phys_gb,
            output: None,
            reason: e,
        },
    }
}

/// RCPT-1323 Sliding-Window Chunker (20% overlap, default 320 words <= ~450 tokens)
/// Prevents silent 512-token truncation on small local embedders (`all-minilm`).
pub fn sliding_window_chunks(text: &str, max_words: usize, overlap_pct: usize) -> Vec<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.is_empty() {
        return vec![String::new()];
    }
    if words.len() <= max_words {
        return vec![words.join(" ")];
    }
    let overlap = ((max_words * overlap_pct) / 100).max(1).min(max_words - 1);
    let step = max_words - overlap;
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < words.len() {
        let end = (start + max_words).min(words.len());
        chunks.push(words[start..end].join(" "));
        if end == words.len() {
            break;
        }
        start += step;
    }
    chunks
}

/// Computes a local neural embedding via Ollama `POST /api/embed` (`127.0.0.1:11434`, zero cloud egress)
/// strictly gated by `GlobalMemoryStatusEx` (`allow_embedder == true`, >= 1.0 GB free) and `keep_alive: "60s"`
/// so the embedding model automatically unloads after 60 seconds of idle time.
/// Automatically applies 20%-overlap sliding-window chunking + L2-normalized mean pooling for long texts.
pub fn gated_embed_ollama(model: &str, text: &str) -> GatedEmbedResponse {
    let gate = memory::probe_memory_gate();
    if !gate.allow_embedder {
        return GatedEmbedResponse {
            executed: false,
            model: model.to_string(),
            dimension: 0,
            ram_gate_tier: gate.admission_tier,
            vector: None,
            reason: format!("BLOCKED_BY_RAM_GATE: {}", gate.reason),
        };
    }

    let chunks = sliding_window_chunks(text, 320, 20);
    let chunk_count = chunks.len();
    let payload = json!({
        "model": model,
        "input": chunks,
        "keep_alive": "60s"
    });

    match http_request("POST", "/api/embed", Some(&payload.to_string()), 30) {
        Ok(raw) => {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(outer) = v.get("embeddings").and_then(|e| e.as_array()) {
                    let mut pooled: Vec<f32> = Vec::new();
                    let mut count = 0usize;
                    for item in outer {
                        if let Some(inner) = item.as_array() {
                            let vec: Vec<f32> = inner
                                .iter()
                                .filter_map(|x| x.as_f64().map(|f| f as f32))
                                .collect();
                            if vec.is_empty() {
                                continue;
                            }
                            if pooled.is_empty() {
                                pooled = vec;
                            } else if pooled.len() == vec.len() {
                                for (p, val) in pooled.iter_mut().zip(vec.iter()) {
                                    *p += *val;
                                }
                            }
                            count += 1;
                        }
                    }
                    if count > 0 && !pooled.is_empty() {
                        let norm: f32 = pooled.iter().map(|x| x * x).sum::<f32>().sqrt();
                        if norm > 1e-6 {
                            for x in &mut pooled {
                                *x /= norm;
                            }
                        }
                        let dim = pooled.len();
                        return GatedEmbedResponse {
                            executed: true,
                            model: model.to_string(),
                            dimension: dim,
                            ram_gate_tier: gate.admission_tier,
                            vector: Some(pooled),
                            reason: format!(
                                "Computed {}-dim neural embedding locally across {} sliding-window chunk(s) (keep_alive=60s)",
                                dim, chunk_count
                            ),
                        };
                    }
                }
            }
            GatedEmbedResponse {
                executed: false,
                model: model.to_string(),
                dimension: 0,
                ram_gate_tier: gate.admission_tier,
                vector: None,
                reason: format!("Ollama /api/embed returned unexpected payload: {}", raw.chars().take(160).collect::<String>()),
            }
        }
        Err(e) => GatedEmbedResponse {
            executed: false,
            model: model.to_string(),
            dimension: 0,
            ram_gate_tier: gate.admission_tier,
            vector: None,
            reason: e,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sliding_window_chunking_prevents_truncation() {
        let short = "Quebec Law 25 sovereign compliance";
        assert_eq!(sliding_window_chunks(short, 320, 20).len(), 1);

        let long_words: Vec<String> = (0..800).map(|i| format!("tok{}", i)).collect();
        let long_text = long_words.join(" ");
        let chunks = sliding_window_chunks(&long_text, 320, 20);
        assert!(chunks.len() >= 3);
        assert!(chunks.last().unwrap().contains("tok799"));
    }
}
