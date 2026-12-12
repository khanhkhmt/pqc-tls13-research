"""Benchmark chữ ký số: ML-DSA (liboqs) vs ECDSA & RSA (cryptography)."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

import config
from utils.metrics import measure_op

try:
    import oqs
except ImportError:
    oqs = None


def _bench_pqc_dsa(alg: str, iterations: int, warmup: int) -> dict[str, Any]:
    msg = config.SAMPLE_MESSAGE
    with oqs.Signature(alg) as signer:
        details = signer.details
        pub_key = signer.generate_keypair()
        signature = signer.sign(msg)

        keygen_stats = measure_op(lambda: signer.generate_keypair(), iterations, warmup)
        sign_stats = measure_op(lambda: signer.sign(msg), iterations, warmup)
        verify_stats = measure_op(
            lambda: signer.verify(msg, signature, pub_key), iterations, warmup
        )

    return {
        "algorithm": alg,
        "category": "PQC (ML-DSA)",
        "nist_level": details.get("claimed_nist_level", ""),
        "public_key_bytes": details["length_public_key"],
        "secret_key_bytes": details["length_secret_key"],
        "signature_bytes": len(signature),
        "keygen_ms": keygen_stats["mean_ms"],
        "keygen_std_ms": keygen_stats["std_ms"],
        "sign_ms": sign_stats["mean_ms"],
        "sign_std_ms": sign_stats["std_ms"],
        "verify_ms": verify_stats["mean_ms"],
        "verify_std_ms": verify_stats["std_ms"],
    }


def _bench_classical_dsa(alg: str, iterations: int, warmup: int) -> dict[str, Any]:
    msg = config.SAMPLE_MESSAGE

    if alg.startswith("ECDSA"):
        curve = ec.SECP256R1() if alg == "ECDSA-P256" else ec.SECP384R1()
        hash_alg = hashes.SHA256() if alg == "ECDSA-P256" else hashes.SHA384()
        nist_level = 1 if alg == "ECDSA-P256" else 3
        category = "Classical (ECC)"

        keygen_fn = lambda: ec.generate_private_key(curve)
        priv = keygen_fn()
        pub = priv.public_key()
        signature = priv.sign(msg, ec.ECDSA(hash_alg))

        pub_bytes = pub.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        priv_bytes = priv.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        keygen_stats = measure_op(keygen_fn, iterations, warmup)
        sign_stats = measure_op(
            lambda: priv.sign(msg, ec.ECDSA(hash_alg)), iterations, warmup
        )
        verify_stats = measure_op(
            lambda: pub.verify(signature, msg, ec.ECDSA(hash_alg)), iterations, warmup
        )
    else:
        key_size = 2048 if alg == "RSA-2048" else 3072
        nist_level = 1
        category = "Classical (RSA)"
        # RSA KeyGen rất chậm nên giới hạn số vòng KeyGen tối đa 20 để tránh treo lâu
        rsa_keygen_iters = min(iterations, 20)
        rsa_warmup = min(warmup, 2)

        keygen_fn = lambda: rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        priv = keygen_fn()
        pub = priv.public_key()
        pss = padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        )
        signature = priv.sign(msg, pss, hashes.SHA256())

        pub_bytes = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_bytes = priv.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        keygen_stats = measure_op(keygen_fn, rsa_keygen_iters, rsa_warmup)
        sign_stats = measure_op(
            lambda: priv.sign(msg, pss, hashes.SHA256()), iterations, warmup
        )
        verify_stats = measure_op(
            lambda: pub.verify(signature, msg, pss, hashes.SHA256()), iterations, warmup
        )

    return {
        "algorithm": alg,
        "category": category,
        "nist_level": nist_level,
        "public_key_bytes": len(pub_bytes),
        "secret_key_bytes": len(priv_bytes),
        "signature_bytes": len(signature),
        "keygen_ms": keygen_stats["mean_ms"],
        "keygen_std_ms": keygen_stats["std_ms"],
        "sign_ms": sign_stats["mean_ms"],
        "sign_std_ms": sign_stats["std_ms"],
        "verify_ms": verify_stats["mean_ms"],
        "verify_std_ms": verify_stats["std_ms"],
    }


def run_dsa_benchmarks(
    iterations: int = config.DEFAULT_ITERATIONS,
    warmup: int = config.WARMUP_ITERATIONS,
) -> list[dict[str, Any]]:
    """Chạy toàn bộ benchmark cho nhóm chữ ký số (ML-DSA / ECDSA / RSA)."""
    rows: list[dict[str, Any]] = []

    if oqs is None:
        print("[Cảnh báo] Chưa cài `liboqs-python` -> Bỏ qua nhóm ML-DSA.")
    else:
        for alg in config.PQC_DSA_ALGORITHMS:
            print(f"  -> Đang đo {alg} ({iterations} vòng)...")
            rows.append(_bench_pqc_dsa(alg, iterations, warmup))

    for alg in config.CLASSICAL_DSA_ALGORITHMS:
        print(f"  -> Đang đo {alg} ({iterations} vòng)...")
        rows.append(_bench_classical_dsa(alg, iterations, warmup))

    return rows
