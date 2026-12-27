//! Zero-Config OpenAI-Compatible Local Sanctuary Endpoint (`http://127.0.0.1:47892/v1`)
//!
//! Port Discipline:
//!   - 5000  = Skies by Veklom (reserved)
//!   - 11434 = Ollama local inference runtime (upstream adapter target)
//!   - 47892 = VEKLOM OpenAI-compatible Sanctuary Gateway
//!
//! Supports `/health`, `/v1/models`, and `/v1/chat/completions` (both JSON and `"stream": true` SSE),
//! enforcing VEKLOM Bounded Capability Contracts (Allowed APIs, Memory Cap, Temporal SLA,
//! NTFS `:Zone.Identifier` MOTW Provenance), honest 3-state `VEKLOM Ready` reporting,
//! live TPM 2.0 / WBCL hardware attestation, and RFC 8785 JCS SHA-256 receipts.

use crate::crypto::jcs;
use crate::resource::{admission, observer};
use crate::win32::latent_apis;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OLLAMA_ADDR: &str = "127.0.0.1:11434";

#[derive(Debug, Clone)]
pub struct CapabilityContract {
    pub contract_id: String,
    pub allowed_apis: HashSet<String>,
    pub max_memory_bytes: u64,
    pub temporal_timeout_ms: u64,
}

impl CapabilityContract {
    pub fn default_sanctuary() -> Self {
        let mut allowed = HashSet::new();
        allowed.insert("chat.completions".to_string());
        allowed.insert("models.list".to_string());
        allowed.insert("tpm.attest".to_string());
        allowed.insert("fs.read.clean".to_string());
        Self {
            contract_id: "DEV_SANCTUARY_001".to_string(),
            allowed_apis: allowed,
            max_memory_bytes: 512 * 1024 * 1024,
            temporal_timeout_ms: 5000,
        }
    }

    pub fn validate(
        &self,
        target_api: &str,
        requested_memory_bytes: u64,
        estimated_duration_ms: u64,
        file_path: Option<&str>,
    ) -> Result<f64, (u16, &'static str, String)> {
        let t0 = Instant::now();
        if !self.allowed_apis.contains(target_api) {
            return Err((
                403,
                "CONTRACT_API_VIOLATION",
                format!("API '{}' is not permitted under Contract {}.", target_api, self.contract_id),
            ));
        }
        if requested_memory_bytes > self.max_memory_bytes {
            return Err((
                429,
                "RESOURCE_BUDGET_EXCEEDED",
                format!(
                    "Requested memory {} exceeds cap {} bytes.",
                    requested_memory_bytes, self.max_memory_bytes
                ),
            ));
        }
        if estimated_duration_ms == 0 || estimated_duration_ms > self.temporal_timeout_ms {
            return Err((
                403,
                "TEMPORAL_SLA_VIOLATION",
                format!(
                    "Estimated duration {}ms exceeds SLA timeout {}ms.",
                    estimated_duration_ms, self.temporal_timeout_ms
                ),
            ));
        }
        if let Some(fp) = file_path {
            if !fp.trim().is_empty() {
                let motw = latent_apis::read_ntfs_motw(Path::new(fp));
                if motw.untrusted_external {
                    return Err((
                        403,
                        "PROVENANCE_VIOLATION_MOTW",
                        format!(
                            "Mark of the Web (ZoneId={:?}) detected on '{}'.",
                            motw.zone_id, fp
                        ),
                    ));
                }
            }
        }
        Ok((t0.elapsed().as_secs_f64() * 1_000_000.0 * 100.0).round() / 100.0)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct OpenAiMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
pub struct AdmissionFixture {
    pub total_memory_mb: Option<u64>,
    pub available_memory_mb: Option<u64>,
    pub cpu_utilization_pct: Option<f64>,
    pub cpu_recent_avg_pct: Option<f64>,
    pub cpu_sample_count: Option<usize>,
    pub active_inference_workloads: Option<usize>,
    pub loaded_model_memory_mb: Option<u64>,
    pub observed_latency_p95_ms: Option<u64>,
    pub observed_latency_samples: Option<usize>,
    pub telemetry_available: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAiChatRequest {
    pub model: Option<String>,
    pub messages: Option<Vec<OpenAiMessage>>,
    pub stream: Option<bool>,
    pub target_api: Option<String>,
    pub file_path: Option<String>,
    pub requested_memory_bytes: Option<u64>,
    pub estimated_duration_ms: Option<u64>,
    pub deadline_ms: Option<u64>,
    pub allow_fallback: Option<bool>,
    pub admission_fixture: Option<AdmissionFixture>,
}

#[derive(Debug, Serialize)]
pub struct SanctuaryReceipt {
    pub receipt_id: String,
    pub contract_id: String,
    pub wbcl_sha256: Option<String>,
    pub canonical_jcs_sha256: String,
    pub issued_at_unix: u64,
}

fn try_forward_ollama(model: &str, messages: &[OpenAiMessage]) -> Result<String, String> {
    let addr = OLLAMA_ADDR.parse().map_err(|e| format!("{}", e))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("Ollama unreachable at {}: {}", OLLAMA_ADDR, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let upstream_model = if model.eq_ignore_ascii_case("veklom-governed") {
        "veklom-sec:latest"
    } else {
        model
    };

    let payload = serde_json::to_string(&json!({
        "model": upstream_model,
        "messages": messages,
        "stream": false
    }))
    .map_err(|e| e.to_string())?;

    // Use HTTP/1.0 so Ollama returns unchunked JSON body directly
    let req = format!(
        "POST /api/chat HTTP/1.0\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        OLLAMA_ADDR,
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).map_err(|e| e.to_string())?;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    let (_, body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from Ollama".to_string())?;
    let v: Value = serde_json::from_str(body.trim()).map_err(|e| e.to_string())?;
    v.get("message")
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Ollama response missing message.content".to_string())
}

pub enum SanctuaryHttpResponse {
    Json(u16, Value),
    Sse(Vec<String>),
}

pub fn handle_http_request(
    method: &str,
    path: &str,
    body: &str,
    contract: &CapabilityContract,
) -> SanctuaryHttpResponse {
    if method == "GET" && path == "/health" {
        let rep = latent_apis::collect_latent_windows_apis(None);
        let ollama_reachable = TcpStream::connect_timeout(
            &OLLAMA_ADDR.parse().unwrap(),
            Duration::from_millis(250),
        )
        .is_ok();

        let readiness_state = if rep.tpm_verification.pcp_provider_opened
            && rep.tpm_verification.wbcl_tcg_log_ok
        {
            "VEKLOM Ready: Hardware-Assisted"
        } else {
            "VEKLOM Ready"
        };

        return SanctuaryHttpResponse::Json(
            200,
            json!({
                "status": "ok",
                "service": "veklomd-sanctuary",
                "readiness_state": readiness_state,
                "ollama_upstream_11434_reachable": ollama_reachable,
                "tpm_pcp_ok": rep.tpm_verification.pcp_provider_opened,
                "wbcl_bytes": rep.tpm_verification.wbcl_bytes,
                "vbs_enclave_model_execution": false
            }),
        );
    }

    if method == "GET" && path == "/v1/resource/status" {
        let snapshot = observer::observe_host_resources();
        let policy = admission::AdmissionPolicy::default();
        return SanctuaryHttpResponse::Json(
            200,
            json!({
                "snapshot": snapshot,
                "policy": policy
            }),
        );
    }

    if method == "GET" && path == "/v1/models" {
        return SanctuaryHttpResponse::Json(
            200,
            json!({
                "object": "list",
                "data": [
                    { "id": "veklom-governed", "object": "model", "owned_by": "veklom-systems" },
                    { "id": "veklom-sec:latest", "object": "model", "owned_by": "ollama-local-11434" }
                ]
            }),
        );
    }

    if method == "POST" && path == "/v1/chat/completions" {
        let req: OpenAiChatRequest = match serde_json::from_str(body) {
            Ok(r) => r,
            Err(e) => {
                return SanctuaryHttpResponse::Json(
                    400,
                    json!({ "error": { "message": format!("Invalid JSON: {}", e), "type": "invalid_request_error", "code": "INVALID_JSON" } }),
                );
            }
        };

        let messages = match req.messages {
            Some(m) if !m.is_empty() => m,
            _ => {
                return SanctuaryHttpResponse::Json(
                    400,
                    json!({ "error": { "message": "Request must include non-empty messages array.", "type": "invalid_request_error", "code": "MISSING_MESSAGES" } }),
                );
            }
        };

        let target_api = req.target_api.as_deref().unwrap_or("chat.completions");
        let mem_bytes = req.requested_memory_bytes.unwrap_or(64 * 1024 * 1024);
        let dur_ms = req.estimated_duration_ms.unwrap_or(250);

        let eval_us = match contract.validate(target_api, mem_bytes, dur_ms, req.file_path.as_deref()) {
            Ok(us) => us,
            Err((status, code, msg)) => {
                return SanctuaryHttpResponse::Json(
                    status,
                    json!({ "error": { "message": msg, "type": "veklom_governance_error", "code": code } }),
                );
            }
        };

        let rep = latent_apis::collect_latent_windows_apis(req.file_path.as_deref().map(Path::new));
        let last_prompt = messages.last().map(|m| m.content.as_str()).unwrap_or("");
        let model = req.model.unwrap_or_else(|| "veklom-governed".to_string());

        // Pre-inference Resource Admission Gate (VEKLOM-RAG-001)
        let mut resource_snapshot = observer::observe_host_resources();
        let (hist_p95, hist_samples) = observer::observed_latency_p95_ms(&model);
        resource_snapshot.observed_latency_p95_ms = hist_p95;
        resource_snapshot.observed_latency_samples = hist_samples;
        if let Some(ref fx) = req.admission_fixture {
            resource_snapshot.source = "explicit_test_fixture".to_string();
            if let Some(t) = fx.total_memory_mb {
                resource_snapshot.total_memory_mb = t;
            }
            if let Some(a) = fx.available_memory_mb {
                resource_snapshot.available_memory_mb = a;
            }
            if let Some(ok) = fx.telemetry_available {
                resource_snapshot.telemetry_available = ok;
                resource_snapshot.memory_telemetry_available = ok;
                if !ok {
                    resource_snapshot.missing_fields = vec!["memory".to_string()];
                }
            }
            if fx.cpu_utilization_pct.is_some() {
                resource_snapshot.cpu_utilization_pct = fx.cpu_utilization_pct;
                resource_snapshot.cpu_telemetry_available = true;
            }
            if fx.cpu_recent_avg_pct.is_some() {
                resource_snapshot.cpu_recent_avg_pct = fx.cpu_recent_avg_pct;
                resource_snapshot.cpu_telemetry_available = true;
            } else if fx.cpu_utilization_pct.is_some() {
                resource_snapshot.cpu_recent_avg_pct = fx.cpu_utilization_pct;
            }
            if let Some(c) = fx.cpu_sample_count {
                resource_snapshot.cpu_sample_count = c;
            }
            if let Some(active) = fx.active_inference_workloads {
                resource_snapshot.active_inference_workloads = active;
            }
            if let Some(loaded_mb) = fx.loaded_model_memory_mb {
                resource_snapshot.loaded_model_memory_mb = loaded_mb;
            }
            if fx.observed_latency_p95_ms.is_some() {
                resource_snapshot.observed_latency_p95_ms = fx.observed_latency_p95_ms;
            }
            if let Some(hs) = fx.observed_latency_samples {
                resource_snapshot.observed_latency_samples = hs;
            }
        }

        let required_memory_mb = (mem_bytes / (1024 * 1024)).max(1);
        let deadline_ms = req.deadline_ms.unwrap_or(contract.temporal_timeout_ms);
        let admission_req = admission::AdmissionRequest {
            required_memory_mb,
            estimated_duration_ms: dur_ms,
            deadline_ms,
            requested_model: model.clone(),
            contract_id: contract.contract_id.clone(),
            allow_fallback: req.allow_fallback,
        };
        let policy = admission::AdmissionPolicy::default();
        let mut admission_receipt =
            admission::evaluate_admission(&resource_snapshot, &admission_req, &policy);

        if matches!(
            admission_receipt.decision,
            admission::AdmissionDecision::Reject | admission::AdmissionDecision::Defer
        ) {
            let status = match admission_receipt.decision {
                admission::AdmissionDecision::Reject => 503,
                admission::AdmissionDecision::Defer => 429,
                _ => 429,
            };
            return SanctuaryHttpResponse::Json(
                status,
                json!({
                    "error": {
                        "message": admission_receipt.reason,
                        "type": "veklom_resource_admission_error",
                        "code": admission_receipt.reason_code
                    },
                    "decision": admission_receipt.decision,
                    "execution_started": false,
                    "workload_execution_verified": false,
                    "platform_verified": rep.tpm_verification.pcp_provider_opened && rep.tpm_verification.wbcl_tcg_log_ok,
                    "resource_admission": admission_receipt
                }),
            );
        }

        let (execution_backend, inference_text) =
            if admission_receipt.decision == admission::AdmissionDecision::Fallback {
                admission_receipt.mark_execution_outcome(false, false);
                (
                    "contract_preserving_fallback".to_string(),
                    format!(
                        "[VEKLOM Sanctuary Resource Fallback — No Heavy Inference Launched]\nContract {} preserved ({:.2} us); Reason: {}; Prompt: {}",
                        contract.contract_id, eval_us, admission_receipt.reason_code, last_prompt
                    ),
                )
            } else {
                let _guard = observer::ActiveWorkloadGuard::enter();
                let infer_t0 = Instant::now();
                match try_forward_ollama(&model, &messages) {
                    Ok(ans) => {
                        let elapsed_ms = infer_t0.elapsed().as_millis() as u64;
                        observer::record_observed_latency_ms(&model, elapsed_ms.max(1));
                        admission_receipt.mark_execution_outcome(true, true);
                        ("ollama_11434".to_string(), ans)
                    }
                    Err(err_msg) => {
                        admission_receipt.mark_execution_outcome(true, false);
                        (
                            "software_governance_fallback".to_string(),
                            format!(
                                "[VEKLOM Sanctuary Governed Response — Software Fallback ({})]\nContract {} PERMITTED ({:.2} us); Prompt: {}",
                                err_msg, contract.contract_id, eval_us, last_prompt
                            ),
                        )
                    }
                }
            };

        let readiness_state = if rep.tpm_verification.pcp_provider_opened && execution_backend == "ollama_11434" {
            "VEKLOM Ready: Hardware-Assisted"
        } else {
            "VEKLOM Ready"
        };

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let receipt_payload = json!({
            "contract_id": contract.contract_id,
            "execution_backend": execution_backend,
            "wbcl_sha256": rep.tpm_verification.wbcl_sha256,
            "reply_sha256": hex::encode(Sha256::digest(inference_text.as_bytes())),
            "issued_at_unix": ts
        });
        let canonical_bytes = jcs::canonicalize(&receipt_payload).unwrap_or_default();
        let jcs_sha256 = hex::encode(Sha256::digest(&canonical_bytes));
        let receipt_id = format!("RCPT-{}", &jcs_sha256[..8].to_uppercase());
        let chat_id = format!("chatcmpl-{}", &jcs_sha256[..12]);

        if req.stream == Some(true) {
            let chunk1 = json!({
                "id": chat_id,
                "object": "chat.completion.chunk",
                "created": ts,
                "model": model,
                "choices": [{ "index": 0, "delta": { "role": "assistant", "content": inference_text }, "finish_reason": Value::Null }]
            });
            let chunk2 = json!({
                "id": chat_id,
                "object": "chat.completion.chunk",
                "created": ts,
                "model": model,
                "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
                "veklom_receipt_id": receipt_id,
                "readiness_state": readiness_state
            });
            return SanctuaryHttpResponse::Sse(vec![
                format!("data: {}\n\n", chunk1),
                format!("data: {}\n\n", chunk2),
                "data: [DONE]\n\n".to_string(),
            ]);
        }

        return SanctuaryHttpResponse::Json(
            200,
            json!({
                "id": chat_id,
                "object": "chat.completion",
                "created": ts,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": inference_text },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": (last_prompt.len() / 4).max(1),
                    "completion_tokens": (inference_text.len() / 4).max(1),
                    "total_tokens": ((last_prompt.len() + inference_text.len()) / 4).max(2)
                },
                "readiness_state": readiness_state,
                "execution_backend": execution_backend,
                "resource_admission": admission_receipt,
                "assurance_levels": {
                    "available": ["TPM_PCP", "WBCL_LOG", "DirectML_DLL"],
                    "selected": [execution_backend],
                    "executed": [execution_backend],
                    "measured_contract_us": eval_us,
                    "attested_identity": rep.tpm_verification.pcp_provider_opened,
                    "platform_verified": rep.tpm_verification.pcp_provider_opened && rep.tpm_verification.wbcl_tcg_log_ok,
                    "runtime_provider_verified": rep.ai_governance.directml_dll_present || execution_backend == "ollama_11434",
                    "execution_started": admission_receipt.execution_started,
                    "workload_execution_verified": execution_backend == "ollama_11434"
                },
                "veklom_attestation": rep,
                "veklom_receipt": SanctuaryReceipt {
                    receipt_id,
                    contract_id: contract.contract_id.clone(),
                    wbcl_sha256: rep.tpm_verification.wbcl_sha256,
                    canonical_jcs_sha256: jcs_sha256,
                    issued_at_unix: ts,
                }
            }),
        );
    }

    SanctuaryHttpResponse::Json(
        404,
        json!({ "error": { "message": format!("Route {} {} not found.", method, path), "type": "not_found", "code": "ROUTE_NOT_FOUND" } }),
    )
}

pub fn handle_prefetched_http<R: BufRead, W: Write>(
    request_line: &str,
    mut reader: R,
    mut writer: W,
    expected_bearer_token: Option<&str>,
) {
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or(parts[1]);

    let mut content_len: usize = 0;
    let mut auth_header: Option<String> = None;
    let mut header_line = String::new();
    loop {
        header_line.clear();
        if reader.read_line(&mut header_line).is_err()
            || header_line == "\r\n"
            || header_line == "\n"
            || header_line.is_empty()
        {
            break;
        }
        if let Some((k, v)) = header_line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("authorization") {
                auth_header = Some(val.to_string());
            }
        }
    }

    let mut body_buf = vec![0u8; content_len.min(1024 * 1024)];
    if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        return;
    }
    let body_str = String::from_utf8_lossy(&body_buf);

    // Fail-closed Bearer authentication on /v1/* when running inside unified veklomd serve
    if path.starts_with("/v1/") {
        if let Some(expected) = expected_bearer_token {
            let presented = auth_header
                .as_deref()
                .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
                .map(|s| s.trim());
            let ok = presented == Some(expected);
            if !ok {
                let err_json = serde_json::to_vec(&json!({
                    "error": {
                        "message": "Unauthorized: valid Bearer capability token required on unified veklomd serve gateway.",
                        "type": "authentication_error",
                        "code": "R-ISO02-AMBIENT-DENIED"
                    }
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                let hdr = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_json.len()
                );
                let _ = writer.write_all(hdr.as_bytes());
                let _ = writer.write_all(&err_json);
                let _ = writer.flush();
                return;
            }
        }
    }

    let contract = CapabilityContract::default_sanctuary();
    match handle_http_request(method, path, &body_str, &contract) {
        SanctuaryHttpResponse::Json(status, json_val) => {
            let json_bytes = serde_json::to_vec(&json_val).unwrap_or_else(|_| b"{}".to_vec());
            let reason = match status {
                200 => "OK",
                400 => "Bad Request",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                429 => "Too Many Requests",
                503 => "Service Unavailable",
                _ => "Internal Server Error",
            };
            let header = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status,
                reason,
                json_bytes.len()
            );
            let _ = writer.write_all(header.as_bytes());
            let _ = writer.write_all(&json_bytes);
        }
        SanctuaryHttpResponse::Sse(events) => {
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
            let _ = writer.write_all(header.as_bytes());
            for ev in events {
                let _ = writer.write_all(ev.as_bytes());
            }
        }
    }
    let _ = writer.flush();
}

fn serve_connection(stream: TcpStream, _contract: &CapabilityContract) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.trim().is_empty() {
        return;
    }
    handle_prefetched_http(&request_line, reader, stream, None);
}

pub fn run_sanctuary_server(addr: &str) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("Bind {} failed: {}", addr, e))?;
    let contract = CapabilityContract::default_sanctuary();
    eprintln!("VEKLOM_SANCTUARY_LISTENING http://{}/v1 (upstream Ollama: {})", addr, OLLAMA_ADDR);
    for stream in listener.incoming().flatten() {
        serve_connection(stream, &contract);
    }
    Ok(())
}
