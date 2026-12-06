"""Tests for Stage 23 DuckDB + Polars analytics engine (runnable when duckdb & polars are installed)."""

import json
import pytest

from mantis_analytics.security import SecurityError, confine_path, validate_safe_id


def test_validate_safe_id_rejects_sqli_and_traversal():
    assert validate_safe_id("case_id", "CASE-2026-001") == "CASE-2026-001"
    for bad in ["../etc/passwd", "CASE; DROP TABLE x;--", "CASE UNION SELECT 1", "a\x00b"]:
        with pytest.raises(SecurityError):
            validate_safe_id("case_id", bad)


def test_confine_path_rejects_escape(tmp_path):
    approved = tmp_path / "datalake"
    approved.mkdir()
    ok = approved / "sample.parquet"
    ok.write_bytes(b"PAR1")
    assert confine_path(approved, ok) == ok.resolve()

    with pytest.raises(SecurityError):
        confine_path(approved, tmp_path / "outside.parquet")


def test_duckdb_external_access_locked(tmp_path):
    duckdb = pytest.importorskip("duckdb")
    from mantis_analytics.security import open_locked_duckdb

    con = open_locked_duckdb(memory_limit_mb=128, temp_limit_mb=64, threads=1, temp_dir=str(tmp_path))
    try:
        with pytest.raises(duckdb.InvalidInputException):
            con.execute("SET enable_external_access = true")
    finally:
        con.close()
