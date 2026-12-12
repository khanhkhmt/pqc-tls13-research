# Bảng tổng hợp kết quả Benchmark (ML-KEM / ML-DSA vs RSA / ECC)

## 1. Trao đổi khóa (KEM / KEX)

| algorithm     | family        |   public_key_bytes |   ciphertext_bytes |   Decaps |   Encaps |    KeyGen |
|:--------------|:--------------|-------------------:|-------------------:|---------:|---------:|----------:|
| ECDH-P256     | Classical ECC |                 65 |                 65 |    60.1  |   146.48 |     36.87 |
| ECDH-P384     | Classical ECC |                 97 |                 97 |  1313.77 |  2856.56 |   1400.02 |
| ML-KEM-1024   | PQC (liboqs)  |               1568 |               1568 |   105.94 |   316.95 |    269.96 |
| ML-KEM-512    | PQC (liboqs)  |                800 |                768 |    62.45 |   312.69 |    227.71 |
| ML-KEM-768    | PQC (liboqs)  |               1184 |               1088 |    66.81 |   205.49 |    219.16 |
| RSA-2048-OAEP | Classical RSA |                294 |                256 |   603.38 |    30.59 |  47415.7  |
| RSA-3072-OAEP | Classical RSA |                422 |                384 |  1859.86 |    57.69 | 142120    |
| X25519        | Classical ECC |                 32 |                 32 |    40.89 |    91.56 |     52.44 |


## 2. Chữ ký số (Digital Signatures)

| algorithm    | family        |   public_key_bytes |   signature_bytes |    KeyGen |    Sign |   Verify |   Sign_CV(%) |
|:-------------|:--------------|-------------------:|------------------:|----------:|--------:|---------:|-------------:|
| ECDSA-P256   | Classical ECC |                 65 |                71 |     23.43 |   34.5  |    72.35 |        27.75 |
| ECDSA-P384   | Classical ECC |                 97 |               103 |   1094.04 | 1124.03 |   981.61 |         9.55 |
| Ed25519      | Classical ECC |                 32 |                64 |     39.54 |   39.2  |   115.5  |        12.59 |
| ML-DSA-44    | PQC (liboqs)  |               1312 |              2420 |    167.38 |  393.88 |    82.41 |        52.66 |
| ML-DSA-65    | PQC (liboqs)  |               1952 |              3309 |    212.67 |  623.1  |   137.62 |        55.46 |
| ML-DSA-87    | PQC (liboqs)  |               2592 |              4627 |    333.71 |  884.8  |   231.93 |        44.06 |
| RSA-2048-PSS | Classical RSA |                294 |               256 |  60452.1  |  678.92 |    35.32 |        22    |
| RSA-3072-PSS | Classical RSA |                422 |               384 | 162836    | 1928.51 |    53.02 |        26.45 |


## 3. Bắt tay TLS 1.3 thực tế (OpenSSL 3.5+)

| scenario                    | category      |   server_cert_der_bytes |   client_to_server_bytes |   server_to_client_bytes |   total_handshake_bytes |   mean_ms |   handshakes_per_sec |
|:----------------------------|:--------------|------------------------:|-------------------------:|-------------------------:|------------------------:|----------:|---------------------:|
| X25519 + ECDSA-P256         | Classical ECC |                     465 |                      297 |                      837 |                    1134 |     1.688 |                594.1 |
| X25519 + RSA-2048           | Classical RSA |                     860 |                      297 |                     1416 |                    1713 |     2.08  |                481.7 |
| X25519 + RSA-3072           | Classical RSA |                    1116 |                      297 |                     1800 |                    2097 |     3.453 |                290.2 |
| X25519MLKEM768 + ECDSA-P256 | Hybrid PQC    |                     465 |                     1473 |                     1923 |                    3396 |     2.054 |                488.3 |
| ML-KEM-512 + ML-DSA-44      | Pure PQC      |                    4061 |                     1057 |                     7517 |                    8574 |     2.577 |                388.7 |
| ML-KEM-768 + ML-DSA-65      | Pure PQC      |                    5590 |                     1441 |                    10255 |                   11696 |     3.632 |                276   |
| ML-KEM-1024 + ML-DSA-87     | Pure PQC      |                    7548 |                     1825 |                    14011 |                   15836 |     4.156 |                242.2 |
