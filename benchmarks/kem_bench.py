"""Benchmark trao đổi khóa: ML-KEM (liboqs) vs ECDH (cryptography)."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

import config
from utils.metrics import measure_op

try:
    import oqs
except ImportError:
    oqs = None


def _bench_pqc_kem(alg: str, iterations: int, warmup: int) -> dict[str, Any]:
    with oqs.KeyEncapsulation(alg) as kem:
        details = kem.details
        pub_key = kem.generate_keypair()
        ciphertext, _ = kem.encap_secret(pub_key)

        keygen_stats = measure_op(lambda: kem.generate_keypair(), iterations, warmup)
        encaps_stats = measure_op(lambda: kem.encap_secret(pub_key), iterations, warmup)
        decaps_stats = measure_op(lambda: kem.decap_secret(ciphertext), iterations, warmup)

    return {
        "algorithm": alg,
        "category": "PQC (ML-KEM)",
        "nist_level": details.get("claimed_nist_level", ""),
        "public_key_bytes": details["length_public_key"],
        "secret_key_bytes": details["length_secret_key"],
        "ciphertext_bytes": details["length_ciphertext"],
        "shared_secret_bytes": details["length_shared_secret"],
        "keygen_ms": keygen_stats["mean_ms"],
        "keygen_std_ms": keygen_stats["std_ms"],
        "encaps_ms": encaps_stats["mean_ms"],
        "encaps_std_ms": encaps_stats["std_ms"],
        "decaps_ms": decaps_stats["mean_ms"],
        "decaps_std_ms": decaps_stats["std_ms"],
    }


def _bench_classical_kex(alg: str, iterations: int, warmup: int) -> dict[str, Any]:
    if alg == "X25519":
        nist_level = 1
        keygen_fn = x25519.X25519PrivateKey.generate
        priv_a = keygen_fn()
        priv_b = keygen_fn()
        pub_a = priv_a.public_key()
        pub_b = priv_b.public_key()

        pub_bytes = pub_a.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        priv_bytes = priv_a.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        shared = priv_a.exchange(pub_b)

        # Trong ECDH: phía Server tạo ephemeral key + exchange (tương đương Encaps),
        # phía Client chỉ exchange (tương đương Decaps)
        keygen_stats = measure_op(keygen_fn, iterations, warmup)
        encaps_stats = measure_op(lambda: keygen_fn().exchange(pub_a), iterations, warmup)
        decaps_stats = measure_op(lambda: priv_a.exchange(pub_b), iterations, warmup)
    else:
        curve = ec.SECP256R1() if alg == "ECDH-P256" else ec.SECP384R1()
        nist_level = 1 if alg == "ECDH-P256" else 3
        keygen_fn = lambda: ec.generate_private_key(curve)
        priv_a = keygen_fn()
        priv_b = keygen_fn()
        pub_a = priv_a.public_key()
        pub_b = priv_b.public_key()

        pub_bytes = pub_a.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        priv_bytes = priv_a.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        shared = priv_a.exchange(ec.ECDH(), pub_b)

        keygen_stats = measure_op(keygen_fn, iterations, warmup)
        encaps_stats = measure_op(
            lambda: keygen_fn().exchange(ec.ECDH(), pub_a), iterations, warmup
        )
        decaps_stats = measure_op(
            lambda: priv_a.exchange(ec.ECDH(), pub_b), iterations, warmup
        )

    return {
        "algorithm": alg,
        "category": "Classical (ECC)",
        "nist_level": nist_level,
        "public_key_bytes": len(pub_bytes),
        "secret_key_bytes": len(priv_bytes),
        "ciphertext_bytes": len(pub_bytes),  # Trong ECDH, server gửi public key (KeyShare)
        "shared_secret_bytes": len(shared),
        "keygen_ms": keygen_stats["mean_ms"],
        "keygen_std_ms": keygen_stats["std_ms"],
        "encaps_ms": encaps_stats["mean_ms"],
        "encaps_std_ms": encaps_stats["std_ms"],
        "decaps_ms": decaps_stats["mean_ms"],
        "decaps_std_ms": decaps_stats["std_ms"],
    }


def run_kem_benchmarks(
    iterations: int = config.DEFAULT_ITERATIONS,
    warmup: int = config.WARMUP_ITERATIONS,
) -> list[dict[str, Any]]:
    """Chạy toàn bộ benchmark cho nhóm trao đổi khóa (KEM / ECDH)."""
    rows: list[dict[str, Any]] = []

    if oqs is None:
        print("[Cảnh báo] Chưa cài `liboqs-python` -> Bỏ qua nhóm ML-KEM.")
    else:
        for alg in config.PQC_KEM_ALGORITHMS:
            print(f"  -> Đang đo {alg} ({iterations} vòng)...")
            rows.append(_bench_pqc_kem(alg, iterations, warmup))

    for alg in config.CLASSICAL_KEX_ALGORITHMS:
        print(f"  -> Đang đo {alg} ({iterations} vòng)...")
        rows.append(_bench_classical_kex(alg, iterations, warmup))

    return rows
