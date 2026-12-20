# Tài liệu tham khảo

Thông tin của mỗi mục được đối chiếu ngày 20/12/2026 với nguồn ghi trong cột cuối. Số trong ngoặc vuông dùng chung cho mọi tài liệu của dự án.

## Chuẩn và đặc tả

| Số | Tài liệu | Đối chiếu |
|---|---|---|
| [1] | NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 8/2024. https://csrc.nist.gov/pubs/fips/203/final | Toàn văn PDF |
| [2] | NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, 8/2024. https://csrc.nist.gov/pubs/fips/204/final | Toàn văn PDF |
| [3] | *The Transport Layer Security (TLS) Protocol Version 1.3*, RFC 9846, 7/2026 (thay thế RFC 8446, 8/2018). https://www.rfc-editor.org/rfc/rfc9846 | RFC Editor |
| [4] | *Hybrid Key Exchange in TLS 1.3*, RFC 9954, 7/2026. https://www.rfc-editor.org/rfc/rfc9954 | RFC Editor |
| [5] | K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, RFC 10024, 8/2026. https://www.rfc-editor.org/rfc/rfc10024 | RFC Editor |
| [6] | *ML-KEM Post-Quantum Key Agreement for TLS 1.3*, draft-ietf-tls-mlkem-11, 12/2026. **Bản nháp, chưa là RFC.** | IETF Datatracker |
| [7] | *Use of ML-DSA in TLS 1.3*, draft-ietf-tls-mldsa-06, 12/2026. **Bản nháp, chưa là RFC.** | IETF Datatracker |
| [8] | *Internet X.509 PKI: Algorithm Identifiers for ML-DSA*, RFC 9881, 10/2025. https://www.rfc-editor.org/rfc/rfc9881 | RFC Editor |
| [9] | *Elliptic Curves for Security*, RFC 7748, 1/2016 (X25519) | RFC Editor |
| [10] | *Edwards-Curve Digital Signature Algorithm (EdDSA)*, RFC 8032, 1/2017 (Ed25519) | RFC Editor |
| [11] | *PKCS #1: RSA Cryptography Specifications Version 2.2*, RFC 8017, 11/2016 (RSA-OAEP, RSA-PSS) | RFC Editor |
| [12] | *Internet X.509 PKI Certificate and CRL Profile*, RFC 5280, 5/2008 | RFC Editor |
| [13] | NIST, *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management*. https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final | Trang CSRC |
| [14] | NIST, *IR 8547 (Initial Public Draft): Transition to Post-Quantum Cryptography Standards*. **Bản dự thảo.** https://csrc.nist.gov/pubs/ir/8547/ipd | Toàn văn PDF |
| [15] | NIST, *SP 800-227: Recommendations for Key-Encapsulation Mechanisms*. https://csrc.nist.gov/pubs/sp/800/227/final | Trang CSRC |

## Bài báo khoa học

| Số | Tài liệu | Đối chiếu |
|---|---|---|
| [16] | R. Chhetri, S. Dhakal, A. Gautam, *Benchmarking NIST-Standardised ML-KEM and ML-DSA on ARM Cortex-M0+: Latency, Rejection-Sampling Variance, and Memory on the RP2040*, arXiv:2603.19340v6, 8/2026 | Đọc toàn văn |
| [17] | G. Chhetri, S. Somvanshi, P. Hebli, S. Brotee, S. Das, *Post-Quantum Cryptography and Quantum-Safe Security: A Comprehensive Survey*, arXiv:2510.10436v2, 6/2026 | Đọc toàn văn |
| [18] | P. W. Shor, *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer*, SIAM J. Comput., 1997. doi:10.1137/S0097539795293172 | Crossref |
| [19] | O. Regev, *On Lattices, Learning with Errors, Random Linear Codes, and Cryptography*, J. ACM, 2009. doi:10.1145/1568318.1568324 | Crossref |
| [20] | A. Langlois, D. Stehlé, *Worst-Case to Average-Case Reductions for Module Lattices*, Des. Codes Cryptogr., 2014. doi:10.1007/s10623-014-9938-4 | Crossref |
| [21] | J. Bos và cộng sự, *CRYSTALS-Kyber: A CCA-Secure Module-Lattice-Based KEM*, IEEE EuroS&P 2018. doi:10.1109/EuroSP.2018.00032 | Crossref |
| [22] | L. Ducas và cộng sự, *CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme*, IACR TCHES, 2018. doi:10.46586/tches.v2018.i1.238-268 | Crossref |
| [23] | V. Lyubashevsky, *Fiat-Shamir with Aborts: Applications to Lattice and Factoring-Based Signatures*, ASIACRYPT 2009. doi:10.1007/978-3-642-10366-7_35 | Crossref |
| [24] | C. Paquin, D. Stebila, G. Tamvada, *Benchmarking Post-Quantum Cryptography in TLS*, PQCrypto 2020. doi:10.1007/978-3-030-44223-1_5 | Crossref |
| [25] | D. Sikeridis, P. Kampanakis, M. Devetsikiotis, *Post-Quantum Authentication in TLS 1.3: A Performance Study*, NDSS 2020. doi:10.14722/ndss.2020.24203 | Crossref |
| [26] | P. Kampanakis, W. Childs-Klein, *The Impact of Data-Heavy, Post-Quantum TLS 1.3 on the Time-To-Last-Byte of Web Connections*, MADWeb 2024. doi:10.14722/madweb.2024.23010 | Crossref |
| [27] | D. Stebila, M. Mosca, *Post-Quantum Key Exchange for the Internet and the Open Quantum Safe Project*, SAC 2016. doi:10.1007/978-3-319-69453-5_2 | Crossref |
| [28] | P. Schwabe, D. Stebila, T. Wiggers, *Post-Quantum TLS Without Handshake Signatures*, ACM CCS 2020. doi:10.1145/3372297.3423350 | Crossref |

Các mục [18]–[28] chỉ được dùng cho luận điểm chung mà tên và tóm tắt bài đã nêu. Dự án không trích số liệu cụ thể từ chúng.

## Phần mềm

| Số | Tài liệu |
|---|---|
| [29] | OpenSSL 3.5.10, https://openssl-library.org. ML-KEM, ML-DSA và X25519MLKEM768 có sẵn từ 3.5.0 (4/2025) |
| [30] | Open Quantum Safe, liboqs 0.17.0 và liboqs-python 0.17.0, https://openquantumsafe.org |
| [31] | pyca/cryptography 51.0.1, https://cryptography.io |
| [32] | G. Pope, dilithium-py 1.5.1, https://github.com/GiacomoPope/dilithium-py. Bản cài đặt FIPS 204 thuần Python, dùng làm tham chiếu để đếm vòng lặp |

## Giao thức mạng

| Số | Tài liệu | Đối chiếu |
|---|---|---|
| [33] | J. Chu và cộng sự, *Increasing TCP's Initial Window*, RFC 6928, 4/2013 (Experimental) | RFC Editor |

PDF của [16] và [17] không được đưa lên repository vì quyền phân phối lại chưa được xác minh. Tải từ arXiv theo mã ở trên.
