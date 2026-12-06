"""CLI entrypoint for MANTIS Stage 23 DuckDB + Polars offline analytics."""

from __future__ import annotations

import json
import sys

from .engine import build_derived_features, run_query
from .security import SecurityError


def main() -> int:
    try:
        raw = sys.stdin.read(4 * 1024 * 1024)
        req = json.loads(raw) if raw.strip() else {}
        op = req.get("op", "query")
        if op == "query":
            res = run_query(req)
        elif op == "features":
            res = build_derived_features(req)
        elif op == "health":
            import duckdb  # type: ignore
            import polars  # type: ignore

            res = {"ready": True, "duckdb": duckdb.__version__, "polars": polars.__version__}
        else:
            raise SecurityError(f"unsupported op: {op!r}")
        sys.stdout.write(json.dumps(res) + "\n")
        return 0
    except SecurityError as exc:
        sys.stderr.write(json.dumps({"error": "security_violation", "detail": str(exc)}) + "\n")
        return 2
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(json.dumps({"error": "execution_failed", "detail": str(exc)}) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
