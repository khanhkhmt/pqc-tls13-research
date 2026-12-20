"""Thí nghiệm rejection sampling của ML-DSA.

OpenSSL và liboqs không cho biết số vòng lặp khi ký. Ta không suy đoán con số đó từ thời gian mà làm như sau:
  1. OpenSSL ký ở chế độ deterministic, đo thời gian (chương trình C, --mode rejection).
  2. Một bản cài đặt FIPS 204 độc lập bằng Python (dilithium-py) ký lại đúng thông điệp đó bằng đúng khoá đó,
     và ta đếm số lần nó sinh vector che y, tức số vòng lặp.
  3. Chỉ chấp nhận khi hai chữ ký trùng từng byte. Chữ ký phụ thuộc vào bộ đếm kappa của vòng cuối,
     nên trùng chữ ký nghĩa là hai bên dừng ở cùng một vòng.
"""
import hashlib
import subprocess
from concurrent.futures import ProcessPoolExecutor
from functools import cache

import numpy as np
import pandas as pd
from dilithium_py import ml_dsa

from ..config import BENCH_PRIMITIVES, EXPECTED_REPETITIONS, RAW

SEED = bytes(range(32))     # khoá chỉ dùng để thí nghiệm, trùng với seed trong bench_primitives.c


def MESSAGE(i):
    """Trùng với tls_message() trong bench_primitives.c."""
    return b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + hashlib.sha256(int(i).to_bytes(8, "little")).digest()


def _counting(alg):
    base = getattr(ml_dsa, alg.replace("-", "_"))

    class Counting(type(base)):
        iterations = 0

        def _expand_mask_vector(self, rho, mu):
            self.iterations += 1
            return super()._expand_mask_vector(rho, mu)

    base.__class__ = Counting
    return base


@cache
def reference_keypair(alg, seed=SEED):
    return _counting(alg).key_derive(seed)


def reference_signature(alg, i):
    """Trả về (chữ ký, số vòng lặp) từ bản cài đặt Python."""
    _, sk = reference_keypair(alg)
    impl = getattr(ml_dsa, alg.replace("-", "_"))
    impl.iterations = 0
    sig = impl.sign(sk, MESSAGE(i), deterministic=True)
    return sig, impl.iterations


def _ref(args):
    alg, i = args
    sig, k = reference_signature(alg, i)
    return i, hashlib.sha256(sig).hexdigest(), k


def run(cpu, n=1000, rep=15):
    """Đo xong toàn bộ rồi mới đếm vòng lặp, để phần Python nặng CPU không làm nhiễu phép đo."""
    timed = {}
    for alg in EXPECTED_REPETITIONS:
        out = subprocess.run([str(BENCH_PRIMITIVES), "--mode", "rejection", "--alg", alg, "--n", str(n), "--rep", str(rep),
                              "--warmup", "200", "--cpu", str(cpu)], capture_output=True, text=True, check=True).stdout
        timed[alg] = [line.split(",") for line in out.splitlines()]
    rows = []
    with ProcessPoolExecutor() as pool:
        for alg, lines in timed.items():
            ref = {i: (h, k) for i, h, k in pool.map(_ref, [(alg, i) for i in range(n)], chunksize=10)}
            for i, digest, *ns in lines:
                h, k = ref[int(i)]
                if h != digest:
                    raise RuntimeError(f"{alg} #{i}: chữ ký OpenSSL khác bản tham chiếu, không được dùng số vòng lặp")
                ns = np.array(ns, dtype=np.int64)
                rows.append((alg, int(i), k, int(np.median(ns)), int(ns.min()), int(ns.max()), digest[:16]))
    df = pd.DataFrame(rows, columns=["algorithm", "message", "iterations", "median_ns", "min_ns", "max_ns", "sig_sha256_prefix"])
    df.to_csv(RAW / "rejection_sampling.csv.gz", index=False)
    return df
