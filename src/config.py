"""Đường dẫn và danh mục thuật toán / cấu hình TLS dùng chung cho cả dự án."""
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEPS = Path(os.environ.get("PQC_DEPS", ROOT / ".deps"))
OPENSSL = DEPS / "openssl" / "bin" / "openssl"
BENCH_PRIMITIVES = DEPS / "bin" / "bench_primitives"
TLS_BENCH = DEPS / "bin" / "tls_bench"
CERTS = ROOT / "certs"
RESULTS = ROOT / "results"
RAW, PROCESSED, CHARTS, LOGS = (RESULTS / d for d in ("raw", "processed", "charts", "logs"))

CLASSICAL, HYBRID, PQC = "Classical", "Hybrid", "Post-Quantum"
MIXED = "Classical KEX + PQC signature"     # không phải hybrid: chỉ có X25519 bảo vệ khoá phiên


@dataclass(frozen=True)
class Alg:
    name: str
    family: str
    strength: str      # mức an toàn do chuẩn công bố, KHÔNG phải kết quả đo
    liboqs: bool = False


# "~n bit" là ước lượng trước máy tính CỔ ĐIỂN theo NIST SP 800-57 Part 1 Rev. 5; trước máy tính
# lượng tử đủ mạnh, RSA/ECC bị thuật toán Shor phá. "Category" là mức NIST gán trong FIPS 203/204.
KEX = [
    Alg("X25519", CLASSICAL, "~128 bit cổ điển"),
    Alg("ECDH-P256", CLASSICAL, "~128 bit cổ điển"),
    Alg("ECDH-P384", CLASSICAL, "~192 bit cổ điển"),
    Alg("RSA-2048-OAEP", CLASSICAL, "~112 bit cổ điển"),
    Alg("RSA-3072-OAEP", CLASSICAL, "~128 bit cổ điển"),
    Alg("X25519MLKEM768", HYBRID, "X25519 + Category 3"),
    Alg("ML-KEM-512", PQC, "NIST Category 1", True),
    Alg("ML-KEM-768", PQC, "NIST Category 3", True),
    Alg("ML-KEM-1024", PQC, "NIST Category 5", True),
]
SIG = [
    Alg("RSA-2048-PSS", CLASSICAL, "~112 bit cổ điển"),
    Alg("RSA-3072-PSS", CLASSICAL, "~128 bit cổ điển"),
    Alg("ECDSA-P256", CLASSICAL, "~128 bit cổ điển"),
    Alg("ECDSA-P384", CLASSICAL, "~192 bit cổ điển"),
    Alg("Ed25519", CLASSICAL, "~128 bit cổ điển"),
    Alg("ML-DSA-44", PQC, "NIST Category 2", True),
    Alg("ML-DSA-65", PQC, "NIST Category 3", True),
    Alg("ML-DSA-87", PQC, "NIST Category 5", True),
]
ALGS = {a.name: a for a in KEX + SIG}

# Số vòng lặp kỳ vọng của ML-DSA.Sign, FIPS 204 bảng 1, dòng "Repetitions".
EXPECTED_REPETITIONS = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}


@dataclass(frozen=True)
class TlsConfig:
    id: str
    group: str          # tên nhóm trong OpenSSL
    auth: str           # khoá trong CERT_TYPES
    family: str
    required: bool      # nằm trong bảng TLS-01..TLS-07 của đề bài

    @property
    def kex_label(self):
        return {"MLKEM512": "ML-KEM-512", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
                "secp256r1": "ECDHE P-256"}.get(self.group, self.group)

    @property
    def label(self):
        return f"{self.kex_label} + {self.auth}"


# auth -> (tham số sinh khoá, tên chữ ký CertificateVerify, danh sách chữ ký client chấp nhận).
# Chứng chỉ RSA do CA ký bằng PKCS#1 v1.5 như thực tế trên web; TLS 1.3 cấm PKCS#1 v1.5 trong
# CertificateVerify nên việc quảng bá rsa_pkcs1_sha256 chỉ có tác dụng với chữ ký trên chứng chỉ.
CERT_TYPES = {
    "RSA-2048": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha256:rsa_pkcs1_sha256"),
    "RSA-3072": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"], "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha256:rsa_pkcs1_sha256"),
    "ECDSA-P256": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "ecdsa_secp256r1_sha256", "ecdsa_secp256r1_sha256"),
    "ML-DSA-44": (["-algorithm", "ML-DSA-44"], "mldsa44", "mldsa44"),
    "ML-DSA-65": (["-algorithm", "ML-DSA-65"], "mldsa65", "mldsa65"),
    "ML-DSA-87": (["-algorithm", "ML-DSA-87"], "mldsa87", "mldsa87"),
}

# RSA-3072 được chọn cho TLS-01/04 vì cùng mức ~128 bit với X25519 và P-256; RSA-2048 (~112 bit)
# là cấu hình bổ sung vì vẫn phổ biến trên web.
# TLS-08 bổ sung để đủ lưới 2 nhóm khoá x 3 kiểu xác thực, nhờ đó tách được phần chi phí do
# trao đổi khoá và phần do chữ ký. TLS-09..12 kế thừa kịch bản của repository gốc.
TLS_CONFIGS = [
    TlsConfig("TLS-01", "X25519", "RSA-3072", CLASSICAL, True),
    TlsConfig("TLS-02", "X25519", "ECDSA-P256", CLASSICAL, True),
    TlsConfig("TLS-03", "secp256r1", "ECDSA-P256", CLASSICAL, True),
    TlsConfig("TLS-04", "X25519MLKEM768", "RSA-3072", HYBRID, True),
    TlsConfig("TLS-05", "X25519MLKEM768", "ECDSA-P256", HYBRID, True),
    TlsConfig("TLS-06", "MLKEM768", "ML-DSA-65", PQC, True),
    TlsConfig("TLS-07", "X25519MLKEM768", "ML-DSA-65", HYBRID, True),
    TlsConfig("TLS-08", "X25519", "ML-DSA-65", MIXED, False),
    TlsConfig("TLS-09", "X25519", "RSA-2048", CLASSICAL, False),
    TlsConfig("TLS-10", "X25519MLKEM768", "RSA-2048", HYBRID, False),
    TlsConfig("TLS-11", "MLKEM512", "ML-DSA-44", PQC, False),
    TlsConfig("TLS-12", "MLKEM1024", "ML-DSA-87", PQC, False),
]
TLS_BY_ID = {c.id: c for c in TLS_CONFIGS}
TLS_CIPHER = "TLS_AES_256_GCM_SHA384"
