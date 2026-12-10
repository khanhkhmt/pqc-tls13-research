# Bảng tổng hợp kết quả Benchmark (ML-KEM / ML-DSA vs RSA / ECC)

## 1. So sánh thuật toán Trao đổi khóa (KEM / KEX)

| Thuật toán | Nhóm | Mức bảo mật | Public Key (B) | Secret Key (B) | Ciphertext (B) | KeyGen (µs) | Encaps (µs) | Decaps (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 | PQC (liboqs) | NIST Level 1 (128-bit) | 800 | 1632 | 768 | 128.0 | 127.4 | 39.8 |
| ML-KEM-768 | PQC (liboqs) | NIST Level 3 (192-bit) | 1184 | 2400 | 1088 | 141.9 | 142.8 | 58.5 |
| ML-KEM-1024 | PQC (liboqs) | NIST Level 5 (256-bit) | 1568 | 3168 | 1568 | 166.7 | 193.2 | 94.7 |
| X25519 | Classical ECC | Classical ~128-bit | 32 | 32 | 32 | 50.7 | 96.5 | 45.1 |
| ECDH-P256 | Classical ECC | Classical ~128-bit | 65 | 32 | 65 | 28.4 | 142.2 | 68.0 |
| ECDH-P384 | Classical ECC | Classical ~192-bit | 97 | 48 | 97 | 1502.7 | 3356.8 | 1567.2 |
| RSA-2048-OAEP | Classical RSA | Classical ~112-bit | 294 | 1217 | 256 | 71346.8 | 46.1 | 810.9 |
| RSA-3072-OAEP | Classical RSA | Classical ~128-bit | 422 | 1792 | 384 | 222592.0 | 79.8 | 2450.4 |

## 2. So sánh thuật toán Chữ ký số (Digital Signatures)

| Thuật toán | Nhóm | Mức bảo mật | Public Key (B) | Secret Key (B) | Signature (B) | KeyGen (µs) | Sign (µs) | Sign CV (%) | Verify (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | PQC (liboqs) | NIST Level 2 (128-bit) | 1312 | 2560 | 2420 | 204.5 | 557.5 | 48.3% | 120.9 |
| ML-DSA-65 | PQC (liboqs) | NIST Level 3 (192-bit) | 1952 | 4032 | 3309 | 339.3 | 800.4 | 49.7% | 173.1 |
| ML-DSA-87 | PQC (liboqs) | NIST Level 5 (256-bit) | 2592 | 4896 | 4627 | 391.1 | 928.4 | 44.2% | 269.7 |
| Ed25519 | Classical ECC | Classical ~128-bit | 32 | 32 | 64 | 54.5 | 54.1 | 13.5% | 156.6 |
| ECDSA-P256 | Classical ECC | Classical ~128-bit | 65 | 32 | 71 | 30.3 | 48.0 | 19.7% | 97.3 |
| ECDSA-P384 | Classical ECC | Classical ~192-bit | 97 | 48 | 103 | 1494.4 | 1616.0 | 11.0% | 1370.5 |
| RSA-2048-PSS | Classical RSA | Classical ~112-bit | 294 | 1218 | 256 | 65257.2 | 850.0 | 19.8% | 51.4 |
| RSA-3072-PSS | Classical RSA | Classical ~128-bit | 422 | 1794 | 384 | 204918.4 | 2367.9 | 9.8% | 75.7 |

## 3. Kết quả bắt tay TLS 1.3 thực tế (OpenSSL 3.5)

| Kịch bản TLS 1.3 | Loại | Cert DER (B) | Client->Server (B) | Server->Client (B) | Tổng Wire (B) | Latency Mean (ms) | Latency Median (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| X25519 + ECDSA-P256 | Classical ECC | 465 | 321 | 1369 | 1690 | 2.48 | 2.53 |
| X25519 + RSA-2048 | Classical RSA | 860 | 321 | 1950 | 2271 | 3.11 | 3.03 |
| X25519 + RSA-3072 | Classical RSA | 1116 | 321 | 2334 | 2655 | 4.98 | 4.87 |
| X25519MLKEM768 + ECDSA-P256 | Hybrid PQC | 465 | 1497 | 2458 | 3955 | 3.13 | 3.25 |
| ML-KEM-512 + ML-DSA-44 | Pure PQC | 4061 | 1081 | 8051 | 9132 | 3.88 | 3.78 |
| ML-KEM-768 + ML-DSA-65 | Pure PQC | 5590 | 1465 | 10789 | 12254 | 4.60 | 4.35 |
| ML-KEM-1024 + ML-DSA-87 | Pure PQC | 7548 | 1849 | 14545 | 16394 | 4.98 | 4.79 |
