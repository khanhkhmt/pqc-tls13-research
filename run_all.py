"""
One-command runner for the entire PQC vs RSA/ECC & TLS 1.3 benchmark suite on Windows.
Usage:
    python run_all.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run_step(title: str, script: str, extra_args: list[str] | None = None) -> None:
    print(f"\n{'#' * 78}\n# {title}\n{'#' * 78}")
    cmd = [sys.executable, str(ROOT / "src" / script), *(extra_args or [])]
    res = subprocess.run(cmd)
    if res.returncode != 0:
        raise SystemExit(f"Step failed ({script}) with exit code {res.returncode}")


def main() -> None:
    run_step("STEP 1/3: Cryptographic Primitives Benchmark (liboqs vs RSA/ECC)", "bench_primitives.py")
    run_step("STEP 2/3: Real TLS 1.3 Handshake Benchmark (OpenSSL 3.5+)", "bench_tls13.py")
    run_step("STEP 3/3: Generate Charts (300 DPI) & Markdown Summary Tables", "plot_results.py")
    print("\nALL DONE! Check results/ and results/charts/ for CSVs, tables, and figures.")


if __name__ == "__main__":
    main()
