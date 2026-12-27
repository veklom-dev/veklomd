#!/usr/bin/env python3
"""
VEKLOM Campaign 3 — Live Local Neural Embedding Benchmark (all-minilm via Ollama 127.0.0.1:11434)
Measures real empirical metrics for RCPT-1322 & RCPT-1323 on HP ProBook 440 G8:
  1. Per-document embed latency (p50/p95/p99) vs < 250 ms/doc KEEP bar
  2. Q7-A semantic paraphrase recall vs > 50% KEEP bar (compared against 41.18% 64d trigram baseline)
  3. 100-query OOD negative-control FPR (50 single-token + 50 multi-word) vs <= 5% FPR bar
  4. RCPT-1323 Cheapest Disproving Experiment: 1,000-token tail-passage Q7-A (no chunking vs 20% sliding window)
  5. Cached neural query scan latency (p50/p95) vs < 5.0 ms KEEP bar
"""
import json
import math
import sqlite3
import struct
import time
import urllib.request
from pathlib import Path

OLLAMA_EMBED_URL = "http://127.0.0.1:11434/api/embed"
MODEL_ID = "all-minilm"
BENCH_ROOT = Path(r"C:\Users\veklom\.gemini\antigravity\scratch\veklomd\bench")
RESULTS_DIR = BENCH_ROOT / "results"


def find_latest_bench_dir() -> Path:
    runs = sorted([p for p in RESULTS_DIR.iterdir() if p.is_dir() and p.name.startswith("bench-")])
    if not runs:
        raise FileNotFoundError("No bench-* run directory found")
    return runs[-1]


def sliding_window_chunks(text: str, max_words: int = 200, overlap_pct: int = 20) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    if len(words) <= max_words:
        return [" ".join(words)]
    overlap = max(1, min(max_words - 1, (max_words * overlap_pct) // 100))
    step = max_words - overlap
    chunks = []
    start = 0
    while start < len(words):
        end = min(len(words), start + max_words)
        chunks.append(" ".join(words[start:end]))
        if end == len(words):
            break
        start += step
    return chunks


def ollama_embed(inputs: list[str], model: str = MODEL_ID) -> tuple[list[list[float]], float]:
    payload = json.dumps({"model": model, "input": inputs, "keep_alive": "60s"}).encode("utf-8")
    req = urllib.request.Request(
        OLLAMA_EMBED_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return data["embeddings"], dt_ms


def mean_pool_norm(vecs: list[list[float]]) -> list[float]:
    dim = len(vecs[0])
    out = [0.0] * dim
    for v in vecs:
        for i in range(dim):
            out[i] += v[i]
    norm = math.sqrt(sum(x * x for x in out))
    if norm > 1e-6:
        out = [x / norm for x in out]
    return out


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return round(sorted_vals[idx], 4)


def main() -> None:
    run_dir = find_latest_bench_dir()
    qsuite_path = run_dir / "query_suite.json"
    db_path = run_dir / "bench_veklom.db"
    if not db_path.exists():
        candidates = list(run_dir.glob("*.db")) + list(BENCH_ROOT.glob("**/*.db"))
        db_path = candidates[0]

    print(f"Campaign 3 using run_dir={run_dir.name}, db={db_path.name}, model={MODEL_ID}")

    qsuite = json.loads(qsuite_path.read_text(encoding="utf-8"))
    q7_entry = next(q for q in qsuite if q["query_id"] == "Q7-A")
    expected_q7_paths = {p.lower() for p in q7_entry["expected_paths"]}
    print(f"Ground-truth Q7-A SKILL files in manifest: {len(expected_q7_paths)}")

    # Warm up all-minilm once
    warm_vecs, warm_ms = ollama_embed(["warmup"])
    dim = len(warm_vecs[0])
    print(f"Model {MODEL_ID} warmed up: dim={dim}, warmup_ms={warm_ms:.1f} ms")

    # Read governed assets from veklom_bench.db
    conn = sqlite3.connect(str(db_path))
    rows = conn.execute(
        "SELECT a.asset_id, a.path, a.asset_type, f.snippet FROM assets a JOIN assets_fts f ON a.asset_id = f.asset_id"
    ).fetchall()
    print(f"Embedding {len(rows)} governed assets from {db_path.name} via local Ollama ({MODEL_ID})...")

    doc_latencies_ms: list[float] = []
    asset_vecs: list[tuple[str, str, str, list[float]]] = []  # (asset_id, path, type, vec)
    for aid, path, atype, snippet in rows:
        text = f"{Path(path).name} {atype} {snippet}"
        chunks = sliding_window_chunks(text, max_words=200, overlap_pct=20)
        vecs, dt_ms = ollama_embed(chunks)
        pooled = mean_pool_norm(vecs)
        doc_latencies_ms.append(dt_ms)
        asset_vecs.append((aid, path, atype, pooled))

    doc_latencies_ms.sort()
    embed_p50 = pct(doc_latencies_ms, 0.50)
    embed_p95 = pct(doc_latencies_ms, 0.95)
    embed_p99 = pct(doc_latencies_ms, 0.99)
    print(f"Per-doc embed latency (N={len(rows)}): p50={embed_p50} ms | p95={embed_p95} ms | p99={embed_p99} ms")

    # Embed Q7-A paraphrase query
    q7_query = "Which tool lets an AI discover authorized assets?"
    q7_vecs, q7_embed_ms = ollama_embed([q7_query])
    q7_vec = mean_pool_norm(q7_vecs)

    # Embed 100 OOD negative control queries (50 single-token + 50 multi-word)
    neg_single = [f"xenomorph-quasar-nonexistent-{i:05d}" for i in range(50)]
    neg_multi = [
        f"purple elephant quantum lasagna recipe step {i} underwater banjo"
        for i in range(50)
    ]
    neg_all = neg_single + neg_multi
    neg_vecs_raw, neg_batch_ms = ollama_embed(neg_all)
    neg_vecs = [mean_pool_norm([v]) for v in neg_vecs_raw]
    print(f"Embedded 100 OOD negative controls in {neg_batch_ms:.1f} ms")

    # Calibrate cosine threshold across Q7-A recall and 100-query OOD FPR
    thresholds = [0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60]
    calibration = []
    q7_scores = [(path.lower(), cosine(q7_vec, v)) for _, path, _, v in asset_vecs]
    q7_scores.sort(key=lambda x: x[1], reverse=True)

    for th in thresholds:
        q7_hits = [p for p, s in q7_scores if s >= th]
        q7_tp = sum(1 for p in q7_hits if p in expected_q7_paths)
        q7_recall = (q7_tp / len(expected_q7_paths)) * 100.0 if expected_q7_paths else 0.0
        q7_prec = (q7_tp / len(q7_hits)) * 100.0 if q7_hits else 0.0

        neg_fp = 0
        for nv in neg_vecs:
            max_sim = max(cosine(nv, v) for _, _, _, v in asset_vecs)
            if max_sim >= th:
                neg_fp += 1
        neg_fpr = (neg_fp / len(neg_vecs)) * 100.0
        neg_acc = 100.0 - neg_fpr
        calibration.append({
            "threshold": th,
            "q7_recall_pct": round(q7_recall, 2),
            "q7_precision_pct": round(q7_prec, 2),
            "q7_tp": q7_tp,
            "q7_total_hits": len(q7_hits),
            "neg_100_zero_result_acc_pct": round(neg_acc, 2),
            "neg_100_fpr_pct": round(neg_fpr, 2),
        })
        print(
            f"  cos >= {th:.2f}: Q7-A recall={q7_recall:6.2f}% ({q7_tp}/{len(expected_q7_paths)}, prec={q7_prec:5.1f}%) | "
            f"Neg-100 zero-result={neg_acc:6.2f}% (FPR={neg_fpr:5.1f}%)"
        )

    # Cached query scan latency (1,000 iterations over all governed vectors in memory)
    scan_latencies = []
    for _ in range(1000):
        t0 = time.perf_counter()
        _ = [cosine(q7_vec, v) for _, _, _, v in asset_vecs]
        scan_latencies.append((time.perf_counter() - t0) * 1000.0)
    scan_latencies.sort()
    scan_p50 = pct(scan_latencies, 0.50)
    scan_p95 = pct(scan_latencies, 0.95)
    print(f"Cached neural scan latency (1000 runs x {len(asset_vecs)} vecs): p50={scan_p50} ms | p95={scan_p95} ms")

    # RCPT-1323 Cheapest Disproving Experiment: 1,000-token doc with Q7-A concept at the tail
    boilerplate = " ".join(
        [f"Section {i}: Routine desktop operational maintenance log entry confirming standard telemetry." for i in range(95)]
    )
    tail_concept = "Agent skill allowing a local assistant to inspect authorized inventory records and discover authorized assets."
    long_doc = f"{boilerplate} {tail_concept}"
    word_count = len(long_doc.split())

    # Without chunking (single pass -> truncated by all-minilm 256/512-token limit)
    no_chunk_vecs, no_chunk_ms = ollama_embed([long_doc])
    no_chunk_sim = cosine(q7_vec, mean_pool_norm(no_chunk_vecs))

    # With 20%-overlap sliding window (max-chunk similarity + mean-pooled similarity)
    long_chunks = sliding_window_chunks(long_doc, max_words=180, overlap_pct=20)
    chunk_vecs, chunk_ms = ollama_embed(long_chunks)
    chunk_sims = [cosine(q7_vec, mean_pool_norm([cv])) for cv in chunk_vecs]
    chunk_max_sim = max(chunk_sims)
    chunk_mean_sim = cosine(q7_vec, mean_pool_norm(chunk_vecs))

    print(
        f"RCPT-1323 Long-Doc Test ({word_count} words, {len(long_chunks)} chunks): "
        f"no_chunk_cos={no_chunk_sim:.4f} ({no_chunk_ms:.1f}ms) | "
        f"sliding_max_cos={chunk_max_sim:.4f} | sliding_mean_cos={chunk_mean_sim:.4f} ({chunk_ms:.1f}ms)"
    )

    out = {
        "campaign": "Campaign 3 - Local Neural Embedding (all-minilm)",
        "model": MODEL_ID,
        "dimension": dim,
        "run_dir": str(run_dir),
        "governed_assets_embedded": len(rows),
        "embed_latency_ms": {"p50": embed_p50, "p95": embed_p95, "p99": embed_p99},
        "cached_scan_latency_ms": {"p50": scan_p50, "p95": scan_p95},
        "calibration_curve": calibration,
        "rcpt1323_long_doc_experiment": {
            "word_count": word_count,
            "chunk_count": len(long_chunks),
            "no_chunk_cos": round(no_chunk_sim, 4),
            "no_chunk_ms": round(no_chunk_ms, 2),
            "sliding_max_cos": round(chunk_max_sim, 4),
            "sliding_mean_cos": round(chunk_mean_sim, 4),
            "sliding_ms": round(chunk_ms, 2),
        },
    }
    out_path = RESULTS_DIR / "campaign3_all_minilm.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Saved Campaign 3 results to {out_path}")


if __name__ == "__main__":
    main()
