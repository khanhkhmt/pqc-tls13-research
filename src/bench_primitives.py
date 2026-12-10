"""
Module 1: Cryptographic Primitives Benchmark
Compares NIST Post-Quantum Cryptography (ML-KEM, ML-DSA via liboqs)
against classical RSA and ECC (X25519, ECDH/ECDSA P-256/P-384, Ed25519 via OpenSSL/cryptography).

Outputs:
  - results/kem_benchmark.csv
  - results/sig_benchmark.csv
  - results/sig_sign_distribution.csv  (raw signing latencies for rejection-sampling variance analysis)
"""

from __future__ import annotations

import argparse
import csv
import os
import platform
import time
from pathlib import Path
from typing import Callable, Dict, List

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

from oqs_wrapper import KeyEncapsulation, LibOQS, Signature

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"


def time_operation(fn: Callable[[], None], iterations: int, warmup: int = 10) -> np.ndarray:
    """Run warm-up iterations then measure per-iteration latency in microseconds."""
    for _ in range(warmup):
        fn()

    samples_us = np.empty(iterations, dtype=np.float64)
    perf_counter_ns = time.perf_counter_ns
    for i in range(iterations):
        t0 = perf_counter_ns()
        fn()
        t1 = perf_counter_ns()
        samples_us[i] = (t1 - t0) / 1000.0
    return samples_us


def summarize_samples(samples_us: np.ndarray) -> Dict[str, float]:
    mean_us = float(np.mean(samples_us))
    std_us = float(np.std(samples_us, ddof=1)) if len(samples_us) > 1 else 0.0
    cv_pct = (std_us / mean_us * 100.0) if mean_us > 0 else 0.0
    return {
        "mean_us": round(mean_us, 2),
        "median_us": round(float(np.median(samples_us)), 2),
        "std_us": round(std_us, 2),
        "min_us": round(float(np.min(samples_us)), 2),
        "p95_us": round(float(np.percentile(samples_us, 95)), 2),
        "p99_us": round(float(np.percentile(samples_us, 99)), 2),
        "cv_pct": round(cv_pct, 2),
        "ops_per_sec": round(1_000_000.0 / mean_us, 1) if mean_us > 0 else 0.0,
    }


def benchmark_kems(iterations: int, rsa_keygen_iters: int) -> List[Dict]:
    rows: List[Dict] = []

    # 1. Post-Quantum ML-KEM via liboqs
    ml_kem_specs = [
        ("ML-KEM-512", "PQC (liboqs)", "NIST Level 1 (128-bit)"),
        ("ML-KEM-768", "PQC (liboqs)", "NIST Level 3 (192-bit)"),
        ("ML-KEM-1024", "PQC (liboqs)", "NIST Level 5 (256-bit)"),
    ]
    for alg, family, sec_level in ml_kem_specs:
        with KeyEncapsulation(alg) as kem:
            assert kem.verify_roundtrip(), f"Roundtrip failed for {alg}"
            kg = summarize_samples(time_operation(kem.keygen_raw, iterations))
            enc = summarize_samples(time_operation(kem.encaps_raw, iterations))
            dec = summarize_samples(time_operation(kem.decaps_raw, iterations))

            for op_name, stats in [("KeyGen", kg), ("Encaps", enc), ("Decaps", dec)]:
                rows.append({
                    "algorithm": alg,
                    "family": family,
                    "security_level": sec_level,
                    "operation": op_name,
                    "public_key_bytes": kem.length_public_key,
                    "secret_key_bytes": kem.length_secret_key,
                    "ciphertext_bytes": kem.length_ciphertext,
                    "shared_secret_bytes": kem.length_shared_secret,
                    "wire_overhead_bytes": kem.length_public_key + kem.length_ciphertext,
                    "iterations": iterations,
                    **stats,
                })
        print(f"  [KEM] {alg:<14} | PK={kem.length_public_key:>5}B CT={kem.length_ciphertext:>5}B | "
              f"KeyGen={kg['mean_us']:>7.1f}us Enc={enc['mean_us']:>7.1f}us Dec={dec['mean_us']:>7.1f}us")

    # 2. Classical X25519 (ECC)
    sk_a = x25519.X25519PrivateKey.generate()
    pk_a = sk_a.public_key()
    sk_b = x25519.X25519PrivateKey.generate()
    pk_b = sk_b.public_key()
    pk_bytes = len(pk_a.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    sk_bytes = len(sk_a.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    ss_bytes = len(sk_a.exchange(pk_b))

    kg = summarize_samples(time_operation(lambda: x25519.X25519PrivateKey.generate(), iterations))
    # In TLS 1.3 ECDHE: client sends PK, server generates ephemeral keypair + computes shared secret (Encaps equivalent)
    # and client computes shared secret (Decaps equivalent)
    enc = summarize_samples(time_operation(lambda: x25519.X25519PrivateKey.generate().exchange(pk_a), iterations))
    dec = summarize_samples(time_operation(lambda: sk_a.exchange(pk_b), iterations))
    for op_name, stats in [("KeyGen", kg), ("Encaps", enc), ("Decaps", dec)]:
        rows.append({
            "algorithm": "X25519",
            "family": "Classical ECC",
            "security_level": "Classical ~128-bit",
            "operation": op_name,
            "public_key_bytes": pk_bytes,
            "secret_key_bytes": sk_bytes,
            "ciphertext_bytes": pk_bytes,  # Server ephemeral public key share
            "shared_secret_bytes": ss_bytes,
            "wire_overhead_bytes": pk_bytes * 2,
            "iterations": iterations,
            **stats,
        })
    print(f"  [KEM] {'X25519':<14} | PK={pk_bytes:>5}B CT={pk_bytes:>5}B | "
          f"KeyGen={kg['mean_us']:>7.1f}us Enc={enc['mean_us']:>7.1f}us Dec={dec['mean_us']:>7.1f}us")

    # 3. Classical ECDH P-256 & P-384
    ecdh_specs = [
        ("ECDH-P256", ec.SECP256R1(), "Classical ~128-bit", 65, 32, 32),
        ("ECDH-P384", ec.SECP384R1(), "Classical ~192-bit", 97, 48, 48),
    ]
    for alg, curve, sec_level, pk_len, sk_len, ss_len in ecdh_specs:
        sk_a = ec.generate_private_key(curve)
        pk_a = sk_a.public_key()
        sk_b = ec.generate_private_key(curve)
        pk_b = sk_b.public_key()

        kg = summarize_samples(time_operation(lambda c=curve: ec.generate_private_key(c), iterations))
        enc = summarize_samples(time_operation(lambda c=curve, p=pk_a: ec.generate_private_key(c).exchange(ec.ECDH(), p), iterations))
        dec = summarize_samples(time_operation(lambda s=sk_a, p=pk_b: s.exchange(ec.ECDH(), p), iterations))
        for op_name, stats in [("KeyGen", kg), ("Encaps", enc), ("Decaps", dec)]:
            rows.append({
                "algorithm": alg,
                "family": "Classical ECC",
                "security_level": sec_level,
                "operation": op_name,
                "public_key_bytes": pk_len,
                "secret_key_bytes": sk_len,
                "ciphertext_bytes": pk_len,
                "shared_secret_bytes": ss_len,
                "wire_overhead_bytes": pk_len * 2,
                "iterations": iterations,
                **stats,
            })
        print(f"  [KEM] {alg:<14} | PK={pk_len:>5}B CT={pk_len:>5}B | "
              f"KeyGen={kg['mean_us']:>7.1f}us Enc={enc['mean_us']:>7.1f}us Dec={dec['mean_us']:>7.1f}us")

    # 4. Classical RSA-OAEP Key Transport (baseline comparison)
    rsa_specs = [
        ("RSA-2048-OAEP", 2048, "Classical ~112-bit"),
        ("RSA-3072-OAEP", 3072, "Classical ~128-bit"),
    ]
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    secret_32 = os.urandom(32)
    for alg, bits, sec_level in rsa_specs:
        sk = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        pk = sk.public_key()
        pk_der = pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        sk_der = sk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        ct = pk.encrypt(secret_32, oaep)

        kg = summarize_samples(time_operation(lambda b=bits: rsa.generate_private_key(65537, b), rsa_keygen_iters, warmup=2))
        enc = summarize_samples(time_operation(lambda p=pk: p.encrypt(secret_32, oaep), iterations))
        dec = summarize_samples(time_operation(lambda s=sk, c=ct: s.decrypt(c, oaep), min(iterations, 200)))

        for op_name, stats, iters in [
            ("KeyGen", kg, rsa_keygen_iters),
            ("Encaps", enc, iterations),
            ("Decaps", dec, min(iterations, 200)),
        ]:
            rows.append({
                "algorithm": alg,
                "family": "Classical RSA",
                "security_level": sec_level,
                "operation": op_name,
                "public_key_bytes": len(pk_der),
                "secret_key_bytes": len(sk_der),
                "ciphertext_bytes": len(ct),
                "shared_secret_bytes": 32,
                "wire_overhead_bytes": len(pk_der) + len(ct),
                "iterations": iters,
                **stats,
            })
        print(f"  [KEM] {alg:<14} | PK={len(pk_der):>5}B CT={len(ct):>5}B | "
              f"KeyGen={kg['mean_us']:>7.1f}us Enc={enc['mean_us']:>7.1f}us Dec={dec['mean_us']:>7.1f}us")

    return rows


def benchmark_signatures(iterations: int, rsa_keygen_iters: int) -> tuple[List[Dict], List[Dict]]:
    rows: List[Dict] = []
    sign_dist_rows: List[Dict] = []
    # Simulated TLS 1.3 CertificateVerify transcript hash payload (~130 bytes)
    message = b"TLS 1.3, server CertificateVerify\x00" + os.urandom(64)

    # 1. Post-Quantum ML-DSA via liboqs
    ml_dsa_specs = [
        ("ML-DSA-44", "PQC (liboqs)", "NIST Level 2 (128-bit)"),
        ("ML-DSA-65", "PQC (liboqs)", "NIST Level 3 (192-bit)"),
        ("ML-DSA-87", "PQC (liboqs)", "NIST Level 5 (256-bit)"),
    ]
    for alg, family, sec_level in ml_dsa_specs:
        with Signature(alg) as sig:
            ok, actual_sig_len = sig.verify_roundtrip(message)
            assert ok, f"Roundtrip failed for {alg}"

            kg_samples = time_operation(sig.keygen_raw, iterations)
            sign_samples = time_operation(lambda s=sig: s.sign_raw(message), iterations)
            ver_samples = time_operation(lambda s=sig: s.verify_raw(message), iterations)

            for idx, val in enumerate(sign_samples):
                sign_dist_rows.append({"algorithm": alg, "family": family, "iteration": idx, "sign_us": round(float(val), 2)})

            kg, sgn, ver = summarize_samples(kg_samples), summarize_samples(sign_samples), summarize_samples(ver_samples)
            for op_name, stats in [("KeyGen", kg), ("Sign", sgn), ("Verify", ver)]:
                rows.append({
                    "algorithm": alg,
                    "family": family,
                    "security_level": sec_level,
                    "operation": op_name,
                    "public_key_bytes": sig.length_public_key,
                    "secret_key_bytes": sig.length_secret_key,
                    "signature_bytes": actual_sig_len,
                    "wire_overhead_bytes": sig.length_public_key + actual_sig_len,
                    "iterations": iterations,
                    **stats,
                })
        print(f"  [SIG] {alg:<14} | PK={sig.length_public_key:>5}B Sig={actual_sig_len:>5}B | "
              f"KeyGen={kg['mean_us']:>7.1f}us Sign={sgn['mean_us']:>7.1f}us (CV={sgn['cv_pct']:>5.1f}%) Ver={ver['mean_us']:>7.1f}us")

    # 2. Classical Ed25519
    sk_ed = ed25519.Ed25519PrivateKey.generate()
    pk_ed = sk_ed.public_key()
    sig_ed = sk_ed.sign(message)
    pk_len = len(pk_ed.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    sk_len = len(sk_ed.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))

    kg_s = time_operation(lambda: ed25519.Ed25519PrivateKey.generate(), iterations)
    sgn_s = time_operation(lambda: sk_ed.sign(message), iterations)
    ver_s = time_operation(lambda: pk_ed.verify(sig_ed, message), iterations)
    for idx, val in enumerate(sgn_s):
        sign_dist_rows.append({"algorithm": "Ed25519", "family": "Classical ECC", "iteration": idx, "sign_us": round(float(val), 2)})

    kg, sgn, ver = summarize_samples(kg_s), summarize_samples(sgn_s), summarize_samples(ver_s)
    for op_name, stats in [("KeyGen", kg), ("Sign", sgn), ("Verify", ver)]:
        rows.append({
            "algorithm": "Ed25519",
            "family": "Classical ECC",
            "security_level": "Classical ~128-bit",
            "operation": op_name,
            "public_key_bytes": pk_len,
            "secret_key_bytes": sk_len,
            "signature_bytes": len(sig_ed),
            "wire_overhead_bytes": pk_len + len(sig_ed),
            "iterations": iterations,
            **stats,
        })
    print(f"  [SIG] {'Ed25519':<14} | PK={pk_len:>5}B Sig={len(sig_ed):>5}B | "
          f"KeyGen={kg['mean_us']:>7.1f}us Sign={sgn['mean_us']:>7.1f}us (CV={sgn['cv_pct']:>5.1f}%) Ver={ver['mean_us']:>7.1f}us")

    # 3. Classical ECDSA P-256 & P-384
    ecdsa_specs = [
        ("ECDSA-P256", ec.SECP256R1(), hashes.SHA256(), "Classical ~128-bit", 65, 32),
        ("ECDSA-P384", ec.SECP384R1(), hashes.SHA384(), "Classical ~192-bit", 97, 48),
    ]
    for alg, curve, hash_alg, sec_level, pk_len, sk_len in ecdsa_specs:
        sk = ec.generate_private_key(curve)
        pk = sk.public_key()
        signature = sk.sign(message, ec.ECDSA(hash_alg))

        kg_s = time_operation(lambda c=curve: ec.generate_private_key(c), iterations)
        sgn_s = time_operation(lambda s=sk, h=hash_alg: s.sign(message, ec.ECDSA(h)), iterations)
        ver_s = time_operation(lambda p=pk, sig_b=signature, h=hash_alg: p.verify(sig_b, message, ec.ECDSA(h)), iterations)
        if alg == "ECDSA-P256":
            for idx, val in enumerate(sgn_s):
                sign_dist_rows.append({"algorithm": alg, "family": "Classical ECC", "iteration": idx, "sign_us": round(float(val), 2)})

        kg, sgn, ver = summarize_samples(kg_s), summarize_samples(sgn_s), summarize_samples(ver_s)
        for op_name, stats in [("KeyGen", kg), ("Sign", sgn), ("Verify", ver)]:
            rows.append({
                "algorithm": alg,
                "family": "Classical ECC",
                "security_level": sec_level,
                "operation": op_name,
                "public_key_bytes": pk_len,
                "secret_key_bytes": sk_len,
                "signature_bytes": len(signature),
                "wire_overhead_bytes": pk_len + len(signature),
                "iterations": iterations,
                **stats,
            })
        print(f"  [SIG] {alg:<14} | PK={pk_len:>5}B Sig={len(signature):>5}B | "
              f"KeyGen={kg['mean_us']:>7.1f}us Sign={sgn['mean_us']:>7.1f}us (CV={sgn['cv_pct']:>5.1f}%) Ver={ver['mean_us']:>7.1f}us")

    # 4. Classical RSA-PSS (2048 & 3072)
    rsa_specs = [
        ("RSA-2048-PSS", 2048, "Classical ~112-bit"),
        ("RSA-3072-PSS", 3072, "Classical ~128-bit"),
    ]
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    for alg, bits, sec_level in rsa_specs:
        sk = rsa.generate_private_key(65537, bits)
        pk = sk.public_key()
        pk_der = pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        sk_der = sk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        signature = sk.sign(message, pss, hashes.SHA256())

        sign_iters = min(iterations, 200)
        kg_s = time_operation(lambda b=bits: rsa.generate_private_key(65537, b), rsa_keygen_iters, warmup=2)
        sgn_s = time_operation(lambda s=sk: s.sign(message, pss, hashes.SHA256()), sign_iters)
        ver_s = time_operation(lambda p=pk, sig_b=signature: p.verify(sig_b, message, pss, hashes.SHA256()), iterations)
        if alg == "RSA-2048-PSS":
            for idx, val in enumerate(sgn_s):
                sign_dist_rows.append({"algorithm": alg, "family": "Classical RSA", "iteration": idx, "sign_us": round(float(val), 2)})

        kg, sgn, ver = summarize_samples(kg_s), summarize_samples(sgn_s), summarize_samples(ver_s)
        for op_name, stats, iters in [("KeyGen", kg, rsa_keygen_iters), ("Sign", sgn, sign_iters), ("Verify", ver, iterations)]:
            rows.append({
                "algorithm": alg,
                "family": "Classical RSA",
                "security_level": sec_level,
                "operation": op_name,
                "public_key_bytes": len(pk_der),
                "secret_key_bytes": len(sk_der),
                "signature_bytes": len(signature),
                "wire_overhead_bytes": len(pk_der) + len(signature),
                "iterations": iters,
                **stats,
            })
        print(f"  [SIG] {alg:<14} | PK={len(pk_der):>5}B Sig={len(signature):>5}B | "
              f"KeyGen={kg['mean_us']:>7.1f}us Sign={sgn['mean_us']:>7.1f}us (CV={sgn['cv_pct']:>5.1f}%) Ver={ver['mean_us']:>7.1f}us")

    return rows, sign_dist_rows


def save_csv(path: Path, rows: List[Dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark ML-KEM & ML-DSA (liboqs) vs RSA/ECC.")
    parser.add_argument("--iterations", type=int, default=500, help="Iterations per fast operation (default: 500)")
    parser.add_argument("--rsa-keygen-iters", type=int, default=20, help="Iterations for RSA keygen (default: 20)")
    args = parser.parse_args()

    oqs = LibOQS.get()
    print("=" * 78)
    print("PQC vs RSA/ECC PRIMITIVES BENCHMARK (Windows Native)")
    print(f"  OS      : {platform.platform()}")
    print(f"  CPU     : {platform.processor() or os.environ.get('PROCESSOR_IDENTIFIER', 'Unknown')}")
    print(f"  Python  : {platform.python_version()}")
    print(f"  liboqs  : {oqs.version} ({oqs.dll_path})")
    print(f"  Iters   : {args.iterations} (RSA KeyGen: {args.rsa_keygen_iters})")
    print("=" * 78)

    print("\n[1/2] Benchmarking Key Encapsulation / Key Exchange (KEM / KEX)...")
    kem_rows = benchmark_kems(args.iterations, args.rsa_keygen_iters)
    save_csv(RESULTS_DIR / "kem_benchmark.csv", kem_rows)

    print("\n[2/2] Benchmarking Digital Signatures (ML-DSA vs RSA/ECC)...")
    sig_rows, sign_dist_rows = benchmark_signatures(args.iterations, args.rsa_keygen_iters)
    save_csv(RESULTS_DIR / "sig_benchmark.csv", sig_rows)
    save_csv(RESULTS_DIR / "sig_sign_distribution.csv", sign_dist_rows)

    print("\nSaved results to:")
    print(f"  - {RESULTS_DIR / 'kem_benchmark.csv'}")
    print(f"  - {RESULTS_DIR / 'sig_benchmark.csv'}")
    print(f"  - {RESULTS_DIR / 'sig_sign_distribution.csv'}")


if __name__ == "__main__":
    main()
