# Windows Native Substrate Benchmark v1 — Run `bench-20261213T064857Z`

- **Corpus**: `corpus-v1` (1000 controlled synthetic files across Groups A–E)
- **VEKLOM Ingest Mode**: `native_veklomd_exe` (3094.0 ms)
- **Campaign 2 Identity Continuity**: rename=`True`, move=`True`, modify=`True`

## Lane Summary (Campaign 1)

| Lane | Overall Coverage | Mean P@1 | Mean P@5 | Mean Recall@10 | Mean MRR | Zero-Result Acc | p50 Latency (ms) | p95 Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Windows Search (SystemIndex) | 0.00% | 0.000 | 0.000 | 0.000 | 0.000 | 100.00% | 58.564 | 21184.394 |
| VEKLOM FTS5 | 83.05% | 0.889 | 1.000 | 0.857 | 0.926 | 100.00% | 0.0 | 15.0 |
| VEKLOM Hybrid RRF | 83.05% | 0.889 | 0.822 | 0.825 | 0.905 | 0.00% | 0.0 | 16.0 |

## Per-Workload Architectural Decision Matrix

| Query ID | Category | WS Cov | FTS5 Cov | Hybrid Cov | WS ms | FTS5 ms | Decision |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| Q1-A | Q1_exact_filename_ai | 0.00% | 100.00% | 100.00% | 66.397 | 15.0 | **VEKLOM-native** |
| Q1-B | Q1_exact_filename_indexed_doc | 0.00% | 100.00% | 100.00% | 15.484 | 0.0 | **Hybrid** |
| Q2-A | Q2_extension_dsl | 0.00% | 100.00% | 100.00% | 14.096 | 0.0 | **VEKLOM-native** |
| Q3-A | Q3_unique_token_indexed_txt | 0.00% | 100.00% | 100.00% | 1845.58 | 0.0 | **Hybrid** |
| Q3-B | Q3_unique_token_hidden_skill | 0.00% | 100.00% | 100.00% | 95.586 | 0.0 | **VEKLOM-native** |
| Q3-C | Q3_unique_token_indexed_skill | 0.00% | 100.00% | 100.00% | 58.564 | 0.0 | **VEKLOM-native** |
| Q6-A | Q6_classification_mcp | 0.00% | 100.00% | 100.00% | 17.953 | 0.0 | **VEKLOM-native** |
| Q7-A | Q7_semantic_paraphrase | 0.00% | 41.18% | 41.18% | 21184.394 | 0.0 | **VEKLOM-native** |
| Q9-A | Q9_negative_zero_result | 100.00% | 100.00% | 0.00% | 166.852 | 0.0 | **Hybrid** |
| Q10-A | Q10_adversarial_unicode_mcp | 0.00% | 100.00% | 100.00% | 26.918 | 0.0 | **VEKLOM-native** |
