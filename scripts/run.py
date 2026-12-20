#!/usr/bin/env python3
"""Điểm vào duy nhất của dự án.

  python scripts/run.py check                kiểm tra môi trường và phiên bản
  python scripts/run.py test                 chạy toàn bộ kiểm thử
  python scripts/run.py demo [TLS-07]        gửi/nhận dữ liệu qua TLS 1.3 thật
  python scripts/run.py bench-algo           đo thuật toán (Module A, B)
  python scripts/run.py bench-tls            đo TLS 1.3 (Module C)
  python scripts/run.py analyze              tạo lại bảng và biểu đồ từ results/raw (Module D)
  python scripts/run.py all                  test + đo tất cả + analyze
Thêm --pilot để chạy thử nhanh vào thư mục tạm, không ghi đè results/.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["check", "test", "demo", "bench-algo", "bench-tls", "analyze", "all"])
    ap.add_argument("config", nargs="?", default="TLS-07")
    ap.add_argument("--text", default="Xin chao TLS 1.3 hau luong tu!")
    ap.add_argument("--pilot", action="store_true")
    a = ap.parse_args()

    from src import config
    if a.pilot:
        out = Path(tempfile.mkdtemp(prefix="pqc-pilot-"))
        config.RESULTS = out
        config.RAW, config.PROCESSED, config.CHARTS, config.LOGS = (out / d for d in ("raw", "processed", "charts", "logs"))
        print(f"pilot: kết quả ở {out}")

    if a.command == "check":
        from src.benchmark import environment
        print(json.dumps(environment.collect(), ensure_ascii=False, indent=2))
        return 0
    if a.command == "demo":
        from src.tls.client_server import run
        out, info, rc = run(config.TLS_BY_ID[a.config], "demo", "--text", a.text)
        print(out if rc == 0 else info["stderr"])
        return rc
    if a.command in ("test", "all"):
        config.LOGS.mkdir(parents=True, exist_ok=True)
        rc = subprocess.run([sys.executable, "-m", "pytest", "-q", str(ROOT / "tests"), f"--junitxml={config.LOGS / 'tests.xml'}",
                             "-o", "junit_family=xunit1"], cwd=ROOT).returncode
        xml = config.LOGS / "tests.xml"
        xml.write_text(re.sub(r' hostname="[^"]*"', "", xml.read_text(encoding="utf-8")), encoding="utf-8")   # không công bố tên máy
        if rc or a.command == "test":
            return rc
    if a.command in ("bench-algo", "bench-tls", "all"):
        from src.benchmark import runner
        what = {"bench-algo": ("primitives", "python"), "bench-tls": ("tls",), "all": ("primitives", "python", "tls")}[a.command]
        runner.run(what, "pilot" if a.pilot else "full")
    if a.command in ("analyze", "all"):
        from src.analysis import report
        report.build()
    return 0


if __name__ == "__main__":
    sys.exit(main())
