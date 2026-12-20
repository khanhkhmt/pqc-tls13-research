import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.config import BENCH_PRIMITIVES, TLS_BENCH  # noqa: E402


@pytest.fixture(scope="session")
def native():
    """Các test cần chương trình C sẽ được bỏ qua trên máy chưa build (ví dụ Windows)."""
    if not (BENCH_PRIMITIVES.exists() and TLS_BENCH.exists()):
        pytest.skip("chưa build chương trình C: chạy scripts/setup_env.sh")
