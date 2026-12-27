//! VEKLOM Resource Assurance (`VEKLOM-RAG-001`).
//!
//! Decouples platform assurance (TPM/WBCL) from runtime inference resource admission.
//! Every inference request is evaluated deterministically before any model workload starts.

pub mod admission;
pub mod observer;
