"""Tổng hợp chi phí mật mã ước tính cho 1 phiên bắt tay TLS 1.3 Handshake."""

from __future__ import annotations

from typing import Any

import pandas as pd

# Các bộ cấu hình TLS 1.3 tiêu biểu để so sánh:
# (Tên cấu hình, Nhóm, Thuật toán KEX/KEM, Thuật toán Chữ ký)
TLS13_SUITES = [
    ("Classical: X25519 + ECDSA-P256", "Classical", "X25519", "ECDSA-P256"),
    ("Classical: ECDH-P256 + RSA-2048", "Classical", "ECDH-P256", "RSA-2048"),
    ("PQC Level 1: ML-KEM-512 + ML-DSA-44", "PQC", "ML-KEM-512", "ML-DSA-44"),
    ("PQC Level 3: ML-KEM-768 + ML-DSA-65", "PQC", "ML-KEM-768", "ML-DSA-65"),
    ("PQC Level 5: ML-KEM-1024 + ML-DSA-87", "PQC", "ML-KEM-1024", "ML-DSA-87"),
]


def simulate_tls13_overhead(
    kem_df: pd.DataFrame,
    dsa_df: pd.DataFrame,
) -> list[dict[str, Any]]:
    """
    Tính tổng dung lượng mật mã truyền qua mạng (Bytes) và tổng thời gian
    xử lý mật mã (ms) trong 1 lần TLS 1.3 Handshake:
      - Client gửi KeyShare (KEM Public Key)
      - Server gửi KeyShare (KEM Ciphertext) + Certificate (DSA Public Key) + CertificateVerify (Signature)
      - Thời gian: KEM (KeyGen + Encaps + Decaps) + DSA (Sign + Verify)
    """
    kem_map = kem_df.set_index("algorithm").to_dict("index")
    dsa_map = dsa_df.set_index("algorithm").to_dict("index")

    rows: list[dict[str, Any]] = []
    for name, group, kem_alg, dsa_alg in TLS13_SUITES:
        if kem_alg not in kem_map or dsa_alg not in dsa_map:
            continue

        k = kem_map[kem_alg]
        d = dsa_map[dsa_alg]

        total_bytes = (
            int(k["public_key_bytes"])
            + int(k["ciphertext_bytes"])
            + int(d["public_key_bytes"])
            + int(d["signature_bytes"])
        )
        total_crypto_ms = round(
            float(k["keygen_ms"])
            + float(k["encaps_ms"])
            + float(k["decaps_ms"])
            + float(d["sign_ms"])
            + float(d["verify_ms"]),
            5,
        )

        rows.append(
            {
                "suite": name,
                "group": group,
                "kem_alg": kem_alg,
                "dsa_alg": dsa_alg,
                "handshake_crypto_bytes": total_bytes,
                "handshake_crypto_ms": total_crypto_ms,
            }
        )

    return rows
