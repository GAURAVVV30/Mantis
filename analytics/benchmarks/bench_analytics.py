"""Offline benchmark script for Stage 23 DuckDB + Polars analytics over synthetic Parquet."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

from mantis_analytics.engine import build_derived_features, run_query


def main() -> int:
    try:
        import duckdb  # noqa: F401
        import polars as pl
    except ImportError as exc:
        print(json.dumps({"status": "unmeasured", "reason": f"missing dependency: {exc}"}))
        return 0

    results = []
    with tempfile.TemporaryDirectory(prefix="mantis-s23-bench-") as tmp:
        root = Path(tmp)
        lake_dir = root / "datalake"
        analytics_dir = root / "analytics"
        lake_dir.mkdir()
        analytics_dir.mkdir()

        for n in (1_000, 10_000, 50_000):
            pq_path = lake_dir / f"synth_{n}.parquet"
            df = pl.DataFrame(
                {
                    "event_id": [f"ev-{i}" for i in range(n)],
                    "case_id": ["CASE-BENCH"] * n,
                    "analysis_job_id": ["JOB-BENCH"] * n,
                    "artifact_id": ["ART-1"] * n,
                    "vm_id": ["VM-1"] * n,
                    "kernel_profile_id": ["default"] * n,
                    "event_type": ["exec" if i % 2 == 0 else "dns_query" for i in range(n)],
                    "event_category": ["process" if i % 2 == 0 else "network" for i in range(n)],
                    "event_timestamp_us": [1_700_000_000_000_000 + i for i in range(n)],
                    "collection_timestamp_us": [1_700_000_000_000_000 + i for i in range(n)],
                    "ingestion_timestamp_us": [1_700_000_000_000_000 + i for i in range(n)],
                    "source": ["bench_src"] * n,
                    "trust_level": ["host_observed"] * n,
                    "evidence_reference": ["ev-ref"] * n,
                    "attributes_json": ["{}"] * n,
                    "processing_status": ["normalized"] * n,
                }
            )
            df.write_parquet(pq_path)

            t0 = time.monotonic()
            qres = run_query(
                {
                    "template": "network_summary",
                    "datalake_root": str(lake_dir),
                    "parquet_files": [str(pq_path)],
                    "case_id": "CASE-BENCH",
                    "limit_rows": 1000,
                }
            )
            q_ms = (time.monotonic() - t0) * 1000

            t1 = time.monotonic()
            fres = build_derived_features(
                {
                    "datalake_root": str(lake_dir),
                    "analytics_root": str(analytics_dir),
                    "parquet_files": [str(pq_path)],
                    "case_id": "CASE-BENCH",
                    "derived_dataset_id": f"ds-{n}",
                }
            )
            f_ms = (time.monotonic() - t1) * 1000
            results.append(
                {
                    "rows": n,
                    "query_ms": round(q_ms, 2),
                    "feature_ms": round(f_ms, 2),
                    "derived_rows": fres["row_count"],
                    "query_rows": qres["row_count"],
                }
            )

    print(json.dumps({"status": "measured", "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
