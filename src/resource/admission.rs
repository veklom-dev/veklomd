//! Deterministic Pre-Inference Resource Admission Decision Engine (`VEKLOM-RAG-001`).
//!
//! Enforces three immediate protections:
//!   A. Memory headroom:      M_a - (M_incremental + M_loaded) >= M_s  (1536 MB provisional reserve)
//!   B. CPU contention:       Uses recent rolling CPU average (`cpu_recent_avg_pct`) rather than 1 reading
//!   C. Deadline feasibility: max(estimated_duration_ms, observed_latency_p95_ms) <= deadline_ms
//!
//! Four explicit decisions: EXECUTE, DEFER, FALLBACK, REJECT.
//! Fails closed on missing/invalid telemetry and never weakens capability contracts on fallback.

use crate::resource::observer::ResourceSnapshot;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Provisional default OS safety reserve (1,536 MB) configurable via `VEKLOM_SYSTEM_RESERVE_MB`.
pub const DEFAULT_SYSTEM_RESERVE_MB: u64 = 1536;
pub const DEFAULT_FALLBACK_MEMORY_MB: u64 = 64;
pub const DEFAULT_MAX_CONCURRENT_WORKLOADS: usize = 1;
pub const DEFAULT_CPU_BUSY_DEFER_PCT: f64 = 95.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdmissionDecision {
    Execute,
    Defer,
    Fallback,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionPolicy {
    pub system_reserve_mb: u64,
    pub max_concurrent_workloads: usize,
    pub cpu_busy_defer_pct: f64,
    pub allow_fallback: bool,
    pub fallback_model: Option<String>,
    pub fallback_required_memory_mb: u64,
    pub contract_permits_fallback: bool,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        let reserve_mb = std::env::var("VEKLOM_SYSTEM_RESERVE_MB")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_SYSTEM_RESERVE_MB);

        Self {
            system_reserve_mb: reserve_mb,
            max_concurrent_workloads: DEFAULT_MAX_CONCURRENT_WORKLOADS,
            cpu_busy_defer_pct: DEFAULT_CPU_BUSY_DEFER_PCT,
            allow_fallback: false,
            fallback_model: Some("deterministic-local-fallback".to_string()),
            fallback_required_memory_mb: DEFAULT_FALLBACK_MEMORY_MB,
            contract_permits_fallback: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionRequest {
    pub required_memory_mb: u64,
    pub estimated_duration_ms: u64,
    pub deadline_ms: u64,
    pub requested_model: String,
    pub contract_id: String,
    pub allow_fallback: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceAdmissionReceipt {
    pub schema: String,
    pub decision: AdmissionDecision,
    pub reason_code: String,
    pub reason: String,
    pub contract_id: String,
    pub contract_preserved: bool,
    pub requested_model: String,
    pub selected_model: Option<String>,
    pub telemetry_source: String,
    pub telemetry_available: bool,
    pub available_memory_mb: u64,
    pub required_memory_mb: u64,
    pub loaded_model_memory_mb: u64,
    pub total_committed_memory_mb: u64,
    pub system_reserve_mb: u64,
    pub projected_free_after_mb: i64,
    pub cpu_utilization_pct: Option<f64>,
    pub cpu_recent_avg_pct: Option<f64>,
    pub cpu_sample_count: usize,
    pub active_inference_workloads: usize,
    pub estimated_duration_ms: u64,
    pub observed_latency_p95_ms: Option<u64>,
    pub observed_latency_samples: usize,
    pub deadline_ms: u64,
    pub missing_fields: Vec<String>,
    pub execution_started: bool,
    pub workload_execution_verified: bool,
    pub evaluated_at_unix: u64,
}

impl ResourceAdmissionReceipt {
    pub fn mark_execution_outcome(&mut self, started: bool, verified: bool) {
        self.execution_started = started;
        self.workload_execution_verified = verified;
    }
}

fn build_receipt(
    decision: AdmissionDecision,
    reason_code: &str,
    reason: String,
    snapshot: &ResourceSnapshot,
    req: &AdmissionRequest,
    policy: &AdmissionPolicy,
    selected_model: Option<String>,
) -> ResourceAdmissionReceipt {
    let total_committed = req
        .required_memory_mb
        .saturating_add(snapshot.loaded_model_memory_mb);
    let projected = snapshot.available_memory_mb as i64 - total_committed as i64;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    ResourceAdmissionReceipt {
        schema: "veklom.resource_admission.v1".to_string(),
        decision,
        reason_code: reason_code.to_string(),
        reason,
        contract_id: req.contract_id.clone(),
        contract_preserved: true,
        requested_model: req.requested_model.clone(),
        selected_model,
        telemetry_source: snapshot.source.clone(),
        telemetry_available: snapshot.telemetry_available,
        available_memory_mb: snapshot.available_memory_mb,
        required_memory_mb: req.required_memory_mb,
        loaded_model_memory_mb: snapshot.loaded_model_memory_mb,
        total_committed_memory_mb: total_committed,
        system_reserve_mb: policy.system_reserve_mb,
        projected_free_after_mb: projected,
        cpu_utilization_pct: snapshot.cpu_utilization_pct,
        cpu_recent_avg_pct: snapshot.cpu_recent_avg_pct,
        cpu_sample_count: snapshot.cpu_sample_count,
        active_inference_workloads: snapshot.active_inference_workloads,
        estimated_duration_ms: req.estimated_duration_ms,
        observed_latency_p95_ms: snapshot.observed_latency_p95_ms,
        observed_latency_samples: snapshot.observed_latency_samples,
        deadline_ms: req.deadline_ms,
        missing_fields: snapshot.missing_fields.clone(),
        execution_started: false,
        workload_execution_verified: false,
        evaluated_at_unix: now,
    }
}

/// Evaluates whether an inference workload may start right now.
/// Pure and deterministic: zero side effects, zero network calls, zero model launches.
pub fn evaluate_admission(
    snapshot: &ResourceSnapshot,
    req: &AdmissionRequest,
    policy: &AdmissionPolicy,
) -> ResourceAdmissionReceipt {
    // 1. Fail closed on missing/invalid telemetry.
    if !snapshot.telemetry_available
        || !snapshot.memory_telemetry_available
        || snapshot.total_memory_mb == 0
    {
        return build_receipt(
            AdmissionDecision::Reject,
            "TELEMETRY_UNAVAILABLE_FAIL_CLOSED",
            "Host memory telemetry is unavailable; failing closed without starting inference."
                .to_string(),
            snapshot,
            req,
            policy,
            None,
        );
    }

    // 2. Fail closed on invalid request bounds.
    if req.required_memory_mb == 0 || req.estimated_duration_ms == 0 || req.deadline_ms == 0 {
        return build_receipt(
            AdmissionDecision::Reject,
            "INVALID_ADMISSION_PARAMETERS",
            "required_memory_mb, estimated_duration_ms, and deadline_ms must all be > 0."
                .to_string(),
            snapshot,
            req,
            policy,
            None,
        );
    }

    let fallback_allowed =
        req.allow_fallback.unwrap_or(policy.allow_fallback) && policy.contract_permits_fallback;

    // 3. Enforce deadline inequality: max(estimated_duration_ms, observed_latency_p95_ms) <= deadline_ms.
    if req.estimated_duration_ms > req.deadline_ms {
        return build_receipt(
            AdmissionDecision::Reject,
            "DEADLINE_UNSATISFIABLE",
            format!(
                "Estimated duration {} ms exceeds request deadline {} ms.",
                req.estimated_duration_ms, req.deadline_ms
            ),
            snapshot,
            req,
            policy,
            None,
        );
    }

    if let Some(p95_ms) = snapshot.observed_latency_p95_ms {
        if p95_ms > req.deadline_ms {
            if fallback_allowed
                && snapshot.available_memory_mb
                    >= policy
                        .system_reserve_mb
                        .saturating_add(policy.fallback_required_memory_mb)
            {
                return build_receipt(
                    AdmissionDecision::Fallback,
                    "DEADLINE_UNSATISFIABLE_HISTORY_FALLBACK",
                    format!(
                        "Observed p95 latency {} ms ({} samples) exceeds deadline {} ms; routing to contract-preserving fallback.",
                        p95_ms, snapshot.observed_latency_samples, req.deadline_ms
                    ),
                    snapshot,
                    req,
                    policy,
                    policy.fallback_model.clone(),
                );
            }
            return build_receipt(
                AdmissionDecision::Reject,
                "DEADLINE_UNSATISFIABLE_HISTORY",
                format!(
                    "Observed p95 latency {} ms ({} samples) exceeds deadline {} ms.",
                    p95_ms, snapshot.observed_latency_samples, req.deadline_ms
                ),
                snapshot,
                req,
                policy,
                None,
            );
        }
    }

    // 4. Exhausted host check: available RAM already below safety reserve M_s.
    if snapshot.available_memory_mb < policy.system_reserve_mb {
        if fallback_allowed
            && snapshot.available_memory_mb
                >= policy
                    .system_reserve_mb
                    .saturating_add(policy.fallback_required_memory_mb)
        {
            return build_receipt(
                AdmissionDecision::Fallback,
                "MEMORY_BELOW_RESERVE_FALLBACK",
                "Host memory constrained; routing to contract-preserving fallback.".to_string(),
                snapshot,
                req,
                policy,
                policy.fallback_model.clone(),
            );
        }
        return build_receipt(
            AdmissionDecision::Reject,
            "HOST_MEMORY_EXHAUSTED",
            format!(
                "Available RAM {} MB is below safety reserve {} MB; refusing to launch workload.",
                snapshot.available_memory_mb, policy.system_reserve_mb
            ),
            snapshot,
            req,
            policy,
            None,
        );
    }

    // 5. Enforce concurrency limit to prevent overlapping CPU/RAM spikes.
    if snapshot.active_inference_workloads >= policy.max_concurrent_workloads {
        if fallback_allowed {
            return build_receipt(
                AdmissionDecision::Fallback,
                "CONCURRENCY_LIMIT_FALLBACK",
                format!(
                    "Active inference workloads ({}) reached limit ({}); using contract-preserving fallback.",
                    snapshot.active_inference_workloads, policy.max_concurrent_workloads
                ),
                snapshot,
                req,
                policy,
                policy.fallback_model.clone(),
            );
        }
        return build_receipt(
            AdmissionDecision::Defer,
            "CONCURRENCY_LIMIT_DEFER",
            format!(
                "Active inference workloads ({}) reached limit ({}); deferring request.",
                snapshot.active_inference_workloads, policy.max_concurrent_workloads
            ),
            snapshot,
            req,
            policy,
            None,
        );
    }

    // 6. Memory headroom inequality: M_a - (M_incremental + M_loaded) >= M_s.
    let total_committed = req
        .required_memory_mb
        .checked_add(snapshot.loaded_model_memory_mb);
    let required_total = total_committed.and_then(|c| c.checked_add(policy.system_reserve_mb));
    let Some(required_total) = required_total else {
        return build_receipt(
            AdmissionDecision::Reject,
            "MEMORY_CALCULATION_OVERFLOW",
            "Memory headroom calculation overflowed; failing closed.".to_string(),
            snapshot,
            req,
            policy,
            None,
        );
    };

    if snapshot.available_memory_mb < required_total {
        let fallback_total = policy
            .fallback_required_memory_mb
            .saturating_add(policy.system_reserve_mb);
        if fallback_allowed && snapshot.available_memory_mb >= fallback_total {
            return build_receipt(
                AdmissionDecision::Fallback,
                "MEMORY_HEADROOM_LOW_FALLBACK",
                format!(
                    "M_a ({} MB) - (M_inc {} MB + M_loaded {} MB) < M_s ({} MB); routing to contract-preserving fallback ({}).",
                    snapshot.available_memory_mb,
                    req.required_memory_mb,
                    snapshot.loaded_model_memory_mb,
                    policy.system_reserve_mb,
                    policy.fallback_model.as_deref().unwrap_or("fallback")
                ),
                snapshot,
                req,
                policy,
                policy.fallback_model.clone(),
            );
        }
        return build_receipt(
            AdmissionDecision::Defer,
            "MEMORY_HEADROOM_LOW_DEFER",
            format!(
                "M_a ({} MB) - (M_inc {} MB + M_loaded {} MB) < M_s ({} MB); deferring inference to protect host responsiveness.",
                snapshot.available_memory_mb,
                req.required_memory_mb,
                snapshot.loaded_model_memory_mb,
                policy.system_reserve_mb
            ),
            snapshot,
            req,
            policy,
            None,
        );
    }

    // 7. Rolling CPU contention check (prefers recent rolling average over single reading).
    let effective_cpu = snapshot.cpu_recent_avg_pct.or(snapshot.cpu_utilization_pct);
    if let Some(cpu_pct) = effective_cpu {
        if cpu_pct >= policy.cpu_busy_defer_pct {
            if fallback_allowed {
                return build_receipt(
                    AdmissionDecision::Fallback,
                    "CPU_SATURATED_FALLBACK",
                    format!(
                        "Recent CPU utilization {:.1}% ({} samples) >= {:.1}%; routing to contract-preserving fallback.",
                        cpu_pct, snapshot.cpu_sample_count, policy.cpu_busy_defer_pct
                    ),
                    snapshot,
                    req,
                    policy,
                    policy.fallback_model.clone(),
                );
            }
            return build_receipt(
                AdmissionDecision::Defer,
                "CPU_SATURATED_DEFER",
                format!(
                    "Recent CPU utilization {:.1}% ({} samples) >= {:.1}%; deferring inference.",
                    cpu_pct, snapshot.cpu_sample_count, policy.cpu_busy_defer_pct
                ),
                snapshot,
                req,
                policy,
                None,
            );
        }
    }

    // 8. All admission checks passed.
    build_receipt(
        AdmissionDecision::Execute,
        "ADMITTED",
        format!(
            "Admitted: M_a ({} MB) - (M_inc {} MB + M_loaded {} MB) >= M_s ({} MB) and T_e ({} ms) <= T_d ({} ms).",
            snapshot.available_memory_mb,
            req.required_memory_mb,
            snapshot.loaded_model_memory_mb,
            policy.system_reserve_mb,
            req.estimated_duration_ms,
            req.deadline_ms
        ),
        snapshot,
        req,
        policy,
        Some(req.requested_model.clone()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_with(
        total_mb: u64,
        avail_mb: u64,
        cpu_pct: Option<f64>,
        active: usize,
    ) -> ResourceSnapshot {
        ResourceSnapshot {
            schema: "veklom.resource_snapshot.v1".to_string(),
            telemetry_available: true,
            memory_telemetry_available: true,
            cpu_telemetry_available: cpu_pct.is_some(),
            total_memory_mb: total_mb,
            available_memory_mb: avail_mb,
            memory_load_pct: if total_mb > 0 {
                (((total_mb.saturating_sub(avail_mb)) as f64 / total_mb as f64) * 100.0) as u32
            } else {
                100
            },
            cpu_utilization_pct: cpu_pct,
            cpu_recent_avg_pct: cpu_pct,
            cpu_sample_count: if cpu_pct.is_some() { 5 } else { 0 },
            active_inference_workloads: active,
            loaded_model_memory_mb: 0,
            observed_latency_p95_ms: None,
            observed_latency_samples: 0,
            source: "unit_test_fixture".to_string(),
            missing_fields: Vec::new(),
            sampled_at_unix: 1_798_360_000,
        }
    }

    fn base_req(
        req_mb: u64,
        est_ms: u64,
        deadline_ms: u64,
        allow_fallback: Option<bool>,
    ) -> AdmissionRequest {
        AdmissionRequest {
            required_memory_mb: req_mb,
            estimated_duration_ms: est_ms,
            deadline_ms,
            requested_model: "veklom-governed".to_string(),
            contract_id: "DEV_SANCTUARY_001".to_string(),
            allow_fallback,
        }
    }

    #[test]
    fn test_healthy_host_executes() {
        let snap = snapshot_with(16100, 6144, Some(32.5), 0);
        let req = base_req(1024, 500, 5000, Some(false));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Execute);
        assert_eq!(rcpt.reason_code, "ADMITTED");
        assert!(rcpt.contract_preserved);
        assert!(!rcpt.execution_started);
        assert!(!rcpt.workload_execution_verified);
    }

    #[test]
    fn test_constrained_defers_when_fallback_not_allowed() {
        let snap = snapshot_with(16100, 2048, Some(40.0), 0);
        let req = base_req(1024, 500, 5000, Some(false));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Defer);
        assert_eq!(rcpt.reason_code, "MEMORY_HEADROOM_LOW_DEFER");
        assert!(rcpt.selected_model.is_none());
    }

    #[test]
    fn test_loaded_model_memory_included_in_headroom() {
        let mut snap = snapshot_with(16100, 5000, Some(25.0), 0);
        snap.loaded_model_memory_mb = 3500;
        let req = base_req(512, 500, 5000, Some(false));
        let policy = AdmissionPolicy::default();
        // 5000 - (512 + 3500) = 988 MB < 1536 MB reserve -> DEFER
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Defer);
        assert_eq!(rcpt.reason_code, "MEMORY_HEADROOM_LOW_DEFER");
        assert_eq!(rcpt.total_committed_memory_mb, 4012);
    }

    #[test]
    fn test_constrained_fallbacks_when_authorized_and_contract_permits() {
        let snap = snapshot_with(16100, 2048, Some(40.0), 0);
        let req = base_req(1024, 500, 5000, Some(true));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Fallback);
        assert_eq!(rcpt.reason_code, "MEMORY_HEADROOM_LOW_FALLBACK");
        assert!(rcpt.contract_preserved);
        assert_eq!(
            rcpt.selected_model.as_deref(),
            Some("deterministic-local-fallback")
        );
    }

    #[test]
    fn test_fallback_blocked_when_contract_forbids() {
        let snap = snapshot_with(16100, 2048, Some(40.0), 0);
        let req = base_req(1024, 500, 5000, Some(true));
        let mut policy = AdmissionPolicy::default();
        policy.contract_permits_fallback = false;
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Defer);
        assert!(rcpt.contract_preserved);
    }

    #[test]
    fn test_exhausted_30mb_host_rejects_without_starting() {
        // Matches real ProBook G8 contention measurement (30 MB free RAM, 99.98% CPU, 45s deadline).
        let snap = snapshot_with(16100, 30, Some(99.98), 0);
        let req = base_req(4198, 2000, 45000, Some(true));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Reject);
        assert_eq!(rcpt.reason_code, "HOST_MEMORY_EXHAUSTED");
        assert!(!rcpt.execution_started);
        assert!(!rcpt.workload_execution_verified);
    }

    #[test]
    fn test_rolling_cpu_saturation_defers() {
        let mut snap = snapshot_with(16100, 8192, Some(72.0), 0);
        // Single latest sample looks fine (72%), but rolling avg is 99.77% -> DEFER
        snap.cpu_recent_avg_pct = Some(99.77);
        snap.cpu_sample_count = 6;
        let req = base_req(512, 500, 45000, Some(false));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Defer);
        assert_eq!(rcpt.reason_code, "CPU_SATURATED_DEFER");
    }

    #[test]
    fn test_observed_latency_history_rejects_deadline_miss() {
        // Matches real contention observation: 77,402 ms vs 45,000 ms deadline.
        let mut snap = snapshot_with(16100, 8192, Some(30.0), 0);
        snap.observed_latency_p95_ms = Some(77_402);
        snap.observed_latency_samples = 3;
        let req = base_req(512, 500, 45_000, Some(false));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Reject);
        assert_eq!(rcpt.reason_code, "DEADLINE_UNSATISFIABLE_HISTORY");
    }

    #[test]
    fn test_missing_telemetry_fails_closed() {
        let mut snap = snapshot_with(0, 0, None, 0);
        snap.telemetry_available = false;
        snap.memory_telemetry_available = false;
        snap.missing_fields = vec!["memory".to_string()];
        let req = base_req(64, 250, 5000, Some(true));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Reject);
        assert_eq!(rcpt.reason_code, "TELEMETRY_UNAVAILABLE_FAIL_CLOSED");
    }

    #[test]
    fn test_invalid_parameters_fail_closed() {
        let snap = snapshot_with(16100, 8192, Some(10.0), 0);
        let req = base_req(0, 250, 5000, Some(false));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Reject);
        assert_eq!(rcpt.reason_code, "INVALID_ADMISSION_PARAMETERS");
    }

    #[test]
    fn test_deadline_violation_rejects() {
        let snap = snapshot_with(16100, 8192, Some(10.0), 0);
        let req = base_req(512, 6000, 5000, Some(true));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Reject);
        assert_eq!(rcpt.reason_code, "DEADLINE_UNSATISFIABLE");
    }

    #[test]
    fn test_concurrency_ceiling_defers() {
        let snap = snapshot_with(16100, 8192, Some(25.0), 1);
        let req = base_req(512, 500, 5000, Some(false));
        let policy = AdmissionPolicy::default();
        let rcpt = evaluate_admission(&snap, &req, &policy);
        assert_eq!(rcpt.decision, AdmissionDecision::Defer);
        assert_eq!(rcpt.reason_code, "CONCURRENCY_LIMIT_DEFER");
    }
}
