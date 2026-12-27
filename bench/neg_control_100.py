import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_benchmark as rb

db_path = Path(r"C:\Users\veklom\.gemini\antigravity\scratch\veklomd\bench\results\bench-20261213T075358Z\bench_veklom.db")
queries = []
for i in range(50):
    queries.append({
        "query_id": f"NC-TOK-{i:02d}",
        "category": "neg_token",
        "veklom_fts": f'"xenomorph-quasar-{i:04d}"',
        "veklom_type": None,
        "expected_paths": [],
    })
for i in range(50):
    queries.append({
        "query_id": f"NC-NL-{i:02d}",
        "category": "neg_nl",
        "veklom_fts": f"purple giraffe skateboarding vulcan crater {i}",
        "veklom_type": None,
        "expected_paths": [],
    })

recs = rb.run_veklom_lane(db_path, queries, "nc-100", "env", "bin", hybrid=True)
tok_fp = sum(1 for r in recs[:50] if r["result_count"] > 0)
nl_fp = sum(1 for r in recs[50:] if r["result_count"] > 0)
lats = sorted(r["latency_ms"] for r in recs)
p50 = lats[len(lats) // 2]
p95 = lats[int(len(lats) * 0.95) - 1]
max_l = max(lats)
print(
    f"100-Query Negative Control Test: single_token_FP={tok_fp}/50, "
    f"multi_word_NL_FP={nl_fp}/50, total_zero_result_acc={100 - tok_fp - nl_fp}/100, "
    f"p50={p50}ms, p95={p95}ms, max={max_l}ms"
)
