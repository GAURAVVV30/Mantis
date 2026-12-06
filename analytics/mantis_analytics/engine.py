"""DuckDB query execution and Polars lazy feature engineering for Stage 23."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from . import FEATURE_SCHEMA_VERSION, SCHEMA_VERSION
from .security import (
    ALLOWLISTED_TEMPLATES,
    SecurityError,
    confine_parquet_inputs,
    confine_path,
    open_locked_duckdb,
    validate_safe_id,
)

TEMPLATE_SQL = {
    "process_activity": """
        SELECT event_id, case_id, analysis_job_id, artifact_id, vm_id, kernel_profile_id,
               event_type, event_category, event_timestamp_us, ingestion_timestamp_us,
               source, trust_level, evidence_reference, processing_status
        FROM read_parquet(?)
        WHERE event_category IN ('process', 'execution', 'vm_lifecycle', 'process_lifecycle')
          AND (? = '' OR case_id = ?)
          AND (? = '' OR analysis_job_id = ?)
        ORDER BY ingestion_timestamp_us ASC, event_id ASC
        LIMIT ?
    """,
    "file_activity": """
        SELECT event_id, case_id, analysis_job_id, artifact_id, vm_id,
               event_type, event_category, event_timestamp_us, ingestion_timestamp_us,
               source, trust_level, evidence_reference, attributes_json, processing_status
        FROM read_parquet(?)
        WHERE event_category IN ('file', 'filesystem_activity', 'static_analysis', 'static_finding')
          AND (? = '' OR case_id = ?)
          AND (? = '' OR analysis_job_id = ?)
        ORDER BY ingestion_timestamp_us ASC, event_id ASC
        LIMIT ?
    """,
    "network_summary": """
        SELECT case_id, analysis_job_id, source, trust_level, event_type,
               COUNT(*) AS event_count
        FROM read_parquet(?)
        WHERE event_category IN ('network', 'dns', 'network_activity')
          AND (? = '' OR case_id = ?)
          AND (? = '' OR analysis_job_id = ?)
        GROUP BY case_id, analysis_job_id, source, trust_level, event_type
        ORDER BY event_count DESC
        LIMIT ?
    """,
    "behavioral_timeline": """
        SELECT event_id, case_id, analysis_job_id, artifact_id, vm_id, kernel_profile_id,
               event_type, event_category, event_timestamp_us, collection_timestamp_us,
               ingestion_timestamp_us, source, trust_level, evidence_reference, processing_status
        FROM read_parquet(?)
        WHERE (? = '' OR case_id = ?)
          AND (? = '' OR analysis_job_id = ?)
        ORDER BY ingestion_timestamp_us ASC, event_id ASC
        LIMIT ?
    """,
    "data_quality": """
        SELECT processing_status, trust_level, COUNT(*) AS row_count,
               SUM(CASE WHEN event_timestamp_us IS NULL THEN 1 ELSE 0 END) AS null_event_ts_count,
               SUM(CASE WHEN evidence_reference IS NULL THEN 1 ELSE 0 END) AS missing_evidence_ref_count
        FROM read_parquet(?)
        WHERE (? = '' OR case_id = ?)
          AND (? = '' OR analysis_job_id = ?)
        GROUP BY processing_status, trust_level
        LIMIT ?
    """,
}


def run_query(req: dict[str, Any]) -> dict[str, Any]:
    t0 = time.monotonic()
    template = str(req.get("template", ""))
    if template not in ALLOWLISTED_TEMPLATES:
        raise SecurityError(f"unsupported or disallowed query template: {template!r}")
    if template not in TEMPLATE_SQL:
        template = "behavioral_timeline"

    datalake_root = req["datalake_root"]
    parquet_files = confine_parquet_inputs(datalake_root, req.get("parquet_files", []))
    if not parquet_files:
        return {
            "schema_version": SCHEMA_VERSION,
            "engine": "python_duckdb_polars",
            "template": template,
            "rows": [],
            "row_count": 0,
            "duration_ms": 0,
        }

    case_id = str(req.get("case_id", ""))
    if case_id:
        validate_safe_id("case_id", case_id)
    job_id = str(req.get("analysis_job_id", ""))
    if job_id:
        validate_safe_id("analysis_job_id", job_id)
    limit = min(max(1, int(req.get("limit_rows", 1000))), int(req.get("max_result_rows", 10000)))

    con = open_locked_duckdb(
        memory_limit_mb=int(req.get("memory_limit_mb", 512)),
        temp_limit_mb=int(req.get("temp_disk_limit_mb", 256)),
        threads=int(req.get("max_threads", 2)),
        temp_dir=req.get("temp_dir"),
    )
    try:
        cur = con.execute(TEMPLATE_SQL[template], [parquet_files, case_id, case_id, job_id, job_id, limit])
        cols = [d[0] for d in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    finally:
        con.close()

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": "python_duckdb_polars",
        "template": template,
        "rows": rows,
        "row_count": len(rows),
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


def build_derived_features(req: dict[str, Any]) -> dict[str, Any]:
    import polars as pl  # type: ignore

    t0 = time.monotonic()
    datalake_root = req["datalake_root"]
    analytics_root = req["analytics_root"]
    parquet_files = confine_parquet_inputs(datalake_root, req.get("parquet_files", []))
    case_id = validate_safe_id("case_id", str(req.get("case_id", "")))
    dataset_id = validate_safe_id("dataset_id", str(req.get("derived_dataset_id", "")))

    out_dir = confine_path(
        analytics_root,
        Path(analytics_root) / "derived" / FEATURE_SCHEMA_VERSION.replace("/", "_") / dataset_id,
    )
    os.makedirs(out_dir, mode=0o750, exist_ok=True)
    out_parquet = out_dir / "features.parquet"

    # Use Polars LazyFrame scanning Stage 22 Parquet directly for memory-bounded feature aggregation.
    lf = pl.scan_parquet(parquet_files).filter(pl.col("case_id") == case_id)
    summary_lf = lf.group_by(["case_id", "analysis_job_id", "event_category", "trust_level"]).agg(
        [
            pl.len().alias("event_count"),
            pl.col("event_id").n_unique().alias("unique_event_ids"),
            pl.col("event_timestamp_us").is_null().sum().alias("missing_timestamp_count"),
        ]
    )
    df = summary_lf.collect(streaming=True)

    # Atomic write via temporary file in confined out_dir
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(out_dir))
    os.close(fd)
    try:
        df.write_parquet(tmp_name, compression="zstd")
        os.chmod(tmp_name, 0o440)
        os.replace(tmp_name, out_parquet)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    sha = hashlib.sha256(out_parquet.read_bytes()).hexdigest()
    return {
        "schema_version": FEATURE_SCHEMA_VERSION,
        "engine": "python_duckdb_polars",
        "derived_dataset_id": dataset_id,
        "parquet_path": str(out_parquet),
        "parquet_sha256": sha,
        "row_count": df.height,
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }
