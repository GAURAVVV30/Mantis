"""Security controls for Stage 23 DuckDB + Polars analytics."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SQL_INJECTION_RE = re.compile(
    r"(;|--|/\*|\*/|\bunion\b\s+\bselect\b|\battach\b|\binstall\b|\bload\b|\bcopy\b\s+.*\bto\b|\bhttpfs\b|\bpragma\b)",
    re.IGNORECASE,
)

ALLOWLISTED_TEMPLATES = {
    "process_activity",
    "file_activity",
    "network_summary",
    "behavioral_timeline",
    "cross_source_correlations",
    "feature_summary",
    "data_quality",
}


class SecurityError(ValueError):
    """Raised when an analytics request violates path, SQL, or resource policy."""


def validate_safe_id(name: str, value: str) -> str:
    if not value or ".." in value or "\x00" in value or not SAFE_ID_RE.match(value):
        raise SecurityError(f"invalid {name}: unsafe identifier")
    if SQL_INJECTION_RE.search(value):
        raise SecurityError(f"invalid {name}: disallowed SQL token")
    return value


def confine_path(approved_root: str | Path, candidate: str | Path) -> Path:
    root = Path(approved_root).resolve(strict=False)
    raw = str(candidate)
    if "\x00" in raw or ".." in Path(raw).parts:
        raise SecurityError("path traversal or NUL byte rejected")
    resolved = Path(raw).resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise SecurityError(f"path {resolved} escapes approved root {root}") from exc
    if resolved.is_symlink():
        raise SecurityError(f"symlink path rejected: {resolved}")
    return resolved


def confine_parquet_inputs(approved_root: str | Path, paths: Iterable[str]) -> list[str]:
    confined: list[str] = []
    for p in paths:
        cp = confine_path(approved_root, p)
        if cp.suffix.lower() != ".parquet":
            raise SecurityError(f"only .parquet inputs allowed: {cp.name}")
        if not cp.is_file():
            raise SecurityError(f"parquet input missing: {cp.name}")
        confined.append(str(cp))
    return confined


def open_locked_duckdb(
    memory_limit_mb: int = 512,
    temp_limit_mb: int = 256,
    threads: int = 2,
    temp_dir: str | None = None,
):
    import duckdb  # type: ignore

    con = duckdb.connect(":memory:")
    con.execute(f"SET memory_limit = '{int(memory_limit_mb)}MB'")
    con.execute(f"SET max_temp_directory_size = '{int(temp_limit_mb)}MB'")
    con.execute(f"SET threads = {max(1, int(threads))}")
    if temp_dir:
        os.makedirs(temp_dir, mode=0o750, exist_ok=True)
        safe_tmp = str(Path(temp_dir).resolve()).replace("'", "''")
        con.execute(f"SET temp_directory = '{safe_tmp}'")
    # Disable external/network/extension access and lock configuration.
    con.execute("SET enable_external_access = false")
    con.execute("SET allow_unsigned_extensions = false")
    con.execute("SET lock_configuration = true")
    return con
