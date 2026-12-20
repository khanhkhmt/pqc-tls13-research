# Bảng tổng hợp kết quả Benchmark (ML-KEM / ML-DSA vs RSA / ECC)

## 1. Trao đổi khóa (KEM / KEX)

| algorithm     | family        |   public_key_bytes |   ciphertext_bytes |   Decaps |   Encaps |    KeyGen |
|:--------------|:--------------|-------------------:|-------------------:|---------:|---------:|----------:|
| ECDH-P256     | Classical ECC |                 65 |                 65 |    38.97 |    50.38 |     10.22 |
| ECDH-P384     | Classical ECC |                 97 |                 97 |   187.8  |   274.89 |     85.44 |
| ML-KEM-1024   | PQC (liboqs)  |               1568 |               1568 |    18.33 |    15.97 |     14.02 |
| ML-KEM-512    | PQC (liboqs)  |                800 |                768 |     9.09 |     8.47 |      7.84 |
| ML-KEM-768    | PQC (liboqs)  |               1184 |               1088 |    13.15 |    11.58 |     10.87 |
| RSA-2048-OAEP | Classical RSA |                294 |                256 |   472.63 |    18.25 |  32819.1  |
| RSA-3072-OAEP | Classical RSA |                422 |                384 |  1271.61 |    30.59 | 150202    |
| X25519        | Classical ECC |                 32 |                 32 |    22.72 |    45.48 |     21.65 |


## 2. Chữ ký số (Digital Signatures)

| algorithm    | family        |   public_key_bytes |   signature_bytes |   KeyGen |    Sign |   Verify |   Sign_CV(%) |
|:-------------|:--------------|-------------------:|------------------:|---------:|--------:|---------:|-------------:|
| ECDSA-P256   | Classical ECC |                 65 |                71 |    10.42 |   17.63 |    51.47 |         2.84 |
| ECDSA-P384   | Classical ECC |                 97 |               103 |    88.72 |  120.85 |   268.04 |         3.03 |
| Ed25519      | Classical ECC |                 32 |                64 |    22.47 |   23.08 |    72.91 |         6.22 |
| ML-DSA-44    | PQC (liboqs)  |               1312 |              2420 |    20.81 |   55.96 |    20.43 |        61.91 |
| ML-DSA-65    | PQC (liboqs)  |               1952 |              3309 |    33.18 |   92.19 |    33.17 |        61.79 |
| ML-DSA-87    | PQC (liboqs)  |               2592 |              4627 |    52.04 |  103.95 |    51.26 |        44.74 |
| RSA-2048-PSS | Classical RSA |                294 |               256 | 35264.2  |  419.01 |    17.87 |         8.24 |
| RSA-3072-PSS | Classical RSA |                422 |               384 | 93073.1  | 1289.59 |    31.7  |         5.44 |


## 3. Bắt tay TLS 1.3 thực tế (OpenSSL 3.5+)

| scenario                    | category      |   server_cert_der_bytes |   client_to_server_bytes |   server_to_client_bytes |   total_handshake_bytes |   mean_ms |   handshakes_per_sec |
|:----------------------------|:--------------|------------------------:|-------------------------:|-------------------------:|------------------------:|----------:|---------------------:|
| X25519 + ECDSA-P256         | Classical ECC |                     453 |                      297 |                      823 |                    1120 |     0.581 |               1775   |
| X25519 + RSA-2048           | Classical RSA |                     847 |                      297 |                     1403 |                    1700 |     0.96  |               1043.1 |
| X25519 + RSA-3072           | Classical RSA |                    1103 |                      297 |                     1787 |                    2084 |     1.992 |                504.8 |
| X25519MLKEM768 + ECDSA-P256 | Hybrid PQC    |                     453 |                     1473 |                     1913 |                    3386 |     0.633 |               1579.6 |
| ML-KEM-512 + ML-DSA-44      | Pure PQC      |                    4048 |                     1057 |                     7504 |                    8561 |     0.893 |               1120   |
| ML-KEM-768 + ML-DSA-65      | Pure PQC      |                    5577 |                     1441 |                    10242 |                   11683 |     1.29  |                775.7 |
| ML-KEM-1024 + ML-DSA-87     | Pure PQC      |                    7535 |                     1825 |                    13998 |                   15823 |     1.335 |                749.4 |
