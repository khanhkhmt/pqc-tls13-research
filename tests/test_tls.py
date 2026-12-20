"""Handshake TLS 1.3 thật: đúng thuật toán, không fallback, từ chối khi chứng chỉ sai."""
import csv
import io

import pytest

from src.config import CERT_TYPES, TLS_BY_ID, TLS_CIPHER, TLS_CONFIGS
from src.tls.certs import ensure_chain
from src.tls.client_server import inspect, run

pytestmark = pytest.mark.usefixtures("native")
# Mã hiệu trong sổ đăng ký IANA TLS SignatureScheme, đọc trực tiếp từ byte của CertificateVerify
SCHEME = {"rsa_pss_rsae_sha256": "0x0804", "ecdsa_secp256r1_sha256": "0x0403", "mldsa44": "0x0904", "mldsa65": "0x0905", "mldsa87": "0x0906"}


@pytest.mark.parametrize("cfg", TLS_CONFIGS, ids=lambda c: c.id)
def test_full_handshake_negotiates_exactly_what_was_asked(cfg):
    r = inspect(cfg)
    sigalg = CERT_TYPES[cfg.auth][1]
    assert r["version"] == "TLSv1.3"
    assert r["group"].lower() == cfg.group.lower()
    assert r["peer_signature"] == sigalg
    assert r["certificate_verify_scheme"] == SCHEME[sigalg]
    assert r["cipher"] == TLS_CIPHER
    assert r["verify_result"] == "ok"
    # ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished x2: đúng 1-RTT, không HelloRetryRequest
    assert [m["type"] for m in r["messages"]] == [1, 2, 8, 11, 15, 20, 20]


def test_group_mismatch_fails_instead_of_falling_back():
    _, info, rc = run(TLS_BY_ID["TLS-06"], "full", "--client-group", "X25519", n=1, warmup=0)
    assert rc != 0 and info["fails"] == 1


def test_signature_mismatch_fails():
    _, info, rc = run(TLS_BY_ID["TLS-07"], "full", "--client-sigalgs", "ecdsa_secp256r1_sha256", n=1, warmup=0)
    assert rc != 0 and info["fails"] == 1


@pytest.mark.parametrize("tid", ["TLS-02", "TLS-07"])
def test_untrusted_ca_is_rejected(tid):
    cfg = TLS_BY_ID[tid]
    _, crt, key = ensure_chain(cfg.auth)
    other_ca, _, _ = ensure_chain(cfg.auth, tag="-other")
    _, info, rc = run(cfg, "full", n=1, warmup=0, chain=(other_ca, crt, key))
    assert rc != 0 and "certificate verify failed" in info["stderr"]


def test_wrong_hostname_is_rejected():
    _, info, rc = run(TLS_BY_ID["TLS-07"], "full", "--host", "example.org", n=1, warmup=0)
    assert rc != 0 and "certificate verify failed" in info["stderr"]


@pytest.mark.parametrize("tid", ["TLS-02", "TLS-07"])
def test_resumption_is_separate_and_skips_certificate(tid):
    cfg = TLS_BY_ID[tid]
    out, info, rc = run(cfg, "resume", n=5, warmup=1)
    rows = list(csv.DictReader(io.StringIO(out)))
    assert rc == 0 and info["fails"] == 0 and len(rows) == 5       # chương trình C tự kiểm tra SSL_session_reused
    assert int(rows[0]["bytes_s2c"]) < inspect(cfg)["bytes_s2c"]


@pytest.mark.parametrize("cfg", [TLS_BY_ID["TLS-05"], TLS_BY_ID["TLS-07"]], ids=lambda c: c.id)
def test_application_data_roundtrip(cfg):
    out, _, rc = run(cfg, "demo", "--text", "du lieu bi mat 123")
    assert rc == 0 and '"du lieu bi mat 123"' in out and "18 byte" in out
