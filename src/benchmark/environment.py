"""Thu thập môi trường thực nghiệm. Không ghi tên máy, tên người dùng hay địa chỉ mạng."""
import json
import os
import platform
import subprocess
import time
from importlib.metadata import version
from pathlib import Path

import psutil

from ..config import BENCH_PRIMITIVES, OPENSSL, RESULTS, ROOT


def _read(p):
    try:
        return Path(p).read_text().strip()
    except OSError:
        return None


def _sh(*cmd):
    try:
        return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, cwd=ROOT).stdout.strip() or None
    except OSError:
        return None


def snapshot():
    """Trạng thái máy tại một thời điểm, ghi kèm mỗi batch để biết nhiễu nền."""
    f = psutil.cpu_freq()
    temps = {k: max(t.current for t in v) for k, v in (psutil.sensors_temperatures() or {}).items() if k in ("coretemp", "k10temp")}
    battery = psutil.sensors_battery()
    return {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "loadavg_1m": round(os.getloadavg()[0], 2), "cpu_mhz_mean": round(f.current) if f else None,
            "cpu_temp_c": next(iter(temps.values()), None), "on_ac_power": battery.power_plugged if battery else None}


def performance_cores():
    """CPU lai của Intel có P-core và E-core tốc độ khác nhau; phải ghim vào cùng một loại nhân."""
    text = _read("/sys/devices/cpu_core/cpus")
    if not text:
        return list(range(os.cpu_count()))
    out = []
    for part in text.split(","):
        a, _, b = part.partition("-")
        out += range(int(a), int(b or a) + 1)
    return out


def pick_cpus():
    """Hai CPU logic nằm trên hai P-core vật lý khác nhau (client, server)."""
    seen, picked = set(), []
    for c in performance_cores():
        core = _read(f"/sys/devices/system/cpu/cpu{c}/topology/core_id")
        if core not in seen:
            seen.add(core)
            picked.append(c)
    return picked[0], picked[1]


def collect():
    cpu = next((line.split(":", 1)[1].strip() for line in (_read("/proc/cpuinfo") or "").splitlines() if line.startswith("model name")), platform.processor())
    flags = next((line.split(":", 1)[1].split() for line in (_read("/proc/cpuinfo") or "").splitlines() if line.startswith("flags")), [])
    osr = platform.freedesktop_os_release() if hasattr(platform, "freedesktop_os_release") else {}
    ossl, liboqs, gcc = _sh(BENCH_PRIMITIVES, "--mode", "version").split("|")
    from cryptography.hazmat.backends.openssl import backend
    client, server = pick_cpus()
    return {
        "os": osr.get("PRETTY_NAME", platform.system()), "kernel": platform.release(), "architecture": platform.machine(),
        "cpu_model": cpu, "cpu_physical_cores": psutil.cpu_count(logical=False), "cpu_logical_cores": psutil.cpu_count(),
        "performance_core_cpus": performance_cores(), "cpu_max_mhz": psutil.cpu_freq().max,
        "cpu_features": [f for f in ("avx2", "avx512f", "aes", "vaes", "sha_ni", "bmi2", "adx") if f in flags],
        "governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "turbo_enabled": {"0": True, "1": False}.get(_read("/sys/devices/system/cpu/intel_pstate/no_turbo")),
        "ram_gib": round(psutil.virtual_memory().total / 2**30, 1),
        "python": platform.python_version(),
        "openssl": ossl, "openssl_build": _sh(OPENSSL, "version", "-f"), "system_openssl_untouched": _sh("/usr/bin/openssl", "version"),
        "liboqs": liboqs, "liboqs_build": "OQS_DIST_BUILD=ON (tự chọn mã AVX2 khi chạy), OQS_USE_OPENSSL=OFF, Release",
        "python_cryptography_openssl": backend.openssl_version_text(),
        "compiler": f"gcc {gcc}", "harness_cflags": "-O2 -std=gnu11 -Wall -Wextra",
        "python_packages": {p: version(p) for p in ("liboqs-python", "cryptography", "dilithium-py", "numpy", "pandas", "matplotlib", "scipy", "pytest")},
        "cpu_pinning": {"primitives": server, "tls_client": client, "tls_server": server},
        "clock": "CLOCK_MONOTONIC_RAW",
        "git_commit": _sh("git", "rev-parse", "HEAD"), "git_dirty": bool(_sh("git", "status", "--porcelain", "--", "src", "scripts", "tests")),
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }


def save(extra=None):
    path = RESULTS / "SYSTEM_ENVIRONMENT.json"
    data = collect() | (extra or {})
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return data
