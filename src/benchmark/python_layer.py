"""Đo ở tầng Python (cryptography, liboqs-python): chi phí mà một ứng dụng Python thực sự thấy.

Kế thừa ý tưởng của notebook gốc, nhưng đo theo vai trò trong TLS và kiểm tra kết quả mỗi lượt.
Chạy được trên cả Windows lẫn Linux. Không dùng tầng này để kết luận về thuật toán, vì hai
thư viện có chi phí lớp gọi khác nhau.
"""
import time

import pandas as pd

from .. import classical, pqc

MESSAGE = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + bytes(32)


def _timed(fn, *args):
    t = time.perf_counter_ns()
    out = fn(*args)
    return out, time.perf_counter_ns() - t


def run(n=500, n_rsa_keygen=20, warmup=20, batch=0):
    rows = []
    for kex in classical.KEX + pqc.KEX:
        count = n_rsa_keygen if kex.name.startswith("RSA") else n
        for i in range(-min(warmup, count), count):
            (state, public), t1 = _timed(kex.client_init)
            (s1, reply), t2 = _timed(kex.server_respond, public)
            s2, t3 = _timed(kex.client_finish, state, reply)
            if s1 != s2:
                raise RuntimeError(f"{kex.name}: hai bên khác bí mật")
            if i >= 0:
                rows += [("python", kex.name, op, batch, i, t) for op, t in (("client_init", t1), ("server_respond", t2), ("client_finish", t3))]
    for sig in classical.SIG + pqc.SIG:
        for i in range(n_rsa_keygen if sig.name.startswith("RSA") else n):
            (public, private), t = _timed(sig.keygen)
            rows.append(("python", sig.name, "keygen", batch, i, t))
        for i in range(-warmup, n):
            s, t1 = _timed(sig.sign, private, MESSAGE)
            ok, t2 = _timed(sig.verify, public, MESSAGE, s)
            if not ok:
                raise RuntimeError(f"{sig.name}: xác minh thất bại")
            if i >= 0:
                rows += [("python", sig.name, "sign", batch, i, t1), ("python", sig.name, "verify", batch, i, t2)]
    return pd.DataFrame(rows, columns=["layer", "algorithm", "op", "batch", "index", "ns"])
