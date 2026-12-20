"""Gọi chương trình tls_bench (client + server TLS 1.3 thật) với một cấu hình cho trước."""
import json
import subprocess

from ..config import CERT_TYPES, TLS_BENCH, TlsConfig
from .certs import ensure_chain


def run(cfg: TlsConfig, mode, *extra, n=1, warmup=20, cpus=None, chain=None):
    """Trả về (stdout, thông tin tổng kết, mã thoát)."""
    ca, crt, key = chain or ensure_chain(cfg.auth)
    _, sigalg, sigalgs = CERT_TYPES[cfg.auth]
    cmd = [str(TLS_BENCH), "--mode", mode, "--group", cfg.group, "--sigalg", sigalg, "--sigalgs", sigalgs,
           "--cert", str(crt), "--key", str(key), "--ca", str(ca), "--n", str(n), "--warmup", str(warmup), *map(str, extra)]
    if cpus:
        cmd += ["--client-cpu", str(cpus[0]), "--server-cpu", str(cpus[1])]
    r = subprocess.run(cmd, capture_output=True, text=True)
    info = {}
    for line in r.stderr.splitlines():
        if line.startswith("{"):
            info = json.loads(line)
    info["stderr"] = r.stderr
    return r.stdout, info, r.returncode


def inspect(cfg, **kw):
    """Một handshake có ghi từng thông điệp. Ném lỗi nếu handshake không đạt."""
    out, info, rc = run(cfg, "inspect", **kw)
    if rc:
        raise RuntimeError(f"{cfg.id}: handshake thất bại\n{info['stderr']}")
    return json.loads(out)
