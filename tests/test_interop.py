"""Đối chứng chéo giữa các bản cài đặt độc lập: OpenSSL (C), liboqs (AVX2), dilithium-py (Python)."""
import hashlib
import json
import subprocess

import pytest

from src.benchmark.rejection import MESSAGE, SEED, reference_signature
from src.config import BENCH_PRIMITIVES, EXPECTED_REPETITIONS, OPENSSL
from src.pqc import oqs

MLDSA = list(EXPECTED_REPETITIONS)


def _ossl(*args):
    r = subprocess.run([str(OPENSSL), *map(str, args)], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


@pytest.mark.parametrize("alg", MLDSA)
def test_deterministic_signatures_are_byte_identical(native, alg):
    """OpenSSL và bản tham chiếu Python cho cùng chữ ký, nên số vòng lặp đếm ở bản tham chiếu cũng là của OpenSSL."""
    out = subprocess.run([str(BENCH_PRIMITIVES), "--mode", "rejection", "--alg", alg, "--n", "3", "--rep", "1"],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        i, digest = line.split(",")[:2]
        sig, iterations = reference_signature(alg, int(i))
        assert hashlib.sha256(sig).hexdigest() == digest
        assert iterations >= 1


@pytest.mark.parametrize("alg", MLDSA)
def test_liboqs_verifies_reference_signature(alg):
    from src.benchmark.rejection import reference_keypair
    pk, _ = reference_keypair(alg, SEED)
    sig, _ = reference_signature(alg, 0)
    with oqs.Signature(alg) as v:
        assert v.verify(MESSAGE(0), sig, pk)
        assert not v.verify(MESSAGE(1), sig, pk)


@pytest.mark.parametrize("alg", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_mlkem_openssl_liboqs(native, alg, tmp_path):
    """liboqs đóng gói, OpenSSL mở gói."""
    key, pub, ct, out = (tmp_path / n for n in ("k.pem", "p.der", "ct", "ss"))
    assert _ossl("genpkey", "-algorithm", alg, "-out", key)[0] == 0
    assert _ossl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub)[0] == 0
    with oqs.KeyEncapsulation(alg) as kem:
        raw = pub.read_bytes()[-kem.details["length_public_key"]:]
        ciphertext, secret = kem.encap_secret(raw)
    ct.write_bytes(ciphertext)
    rc, log = _ossl("pkeyutl", "-decap", "-inkey", key, "-in", ct, "-secret", out)
    assert rc == 0, log
    assert out.read_bytes() == secret


def test_native_sizes_match_fips(native):
    out = subprocess.run([str(BENCH_PRIMITIVES), "--mode", "sizes"], capture_output=True, text=True, check=True).stdout
    s = {r["algorithm"]: r for r in map(json.loads, out.splitlines())}
    assert (s["ML-KEM-768"]["public_key"], s["ML-KEM-768"]["private_key"], s["ML-KEM-768"]["ciphertext_or_share"]) == (1184, 2400, 1088)
    assert (s["ML-DSA-65"]["public_key"], s["ML-DSA-65"]["private_key"], s["ML-DSA-65"]["signature_max"]) == (1952, 4032, 3309)
    # Nhóm lai chỉ là ghép nối: 1184+32 và 1088+32
    assert (s["X25519MLKEM768"]["public_key"], s["X25519MLKEM768"]["ciphertext_or_share"]) == (1216, 1120)
