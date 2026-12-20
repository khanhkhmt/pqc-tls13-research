# Nghiên cứu, triển khai và thực nghiệm mật mã hậu lượng tử (ML-KEM, ML-DSA) cho TLS 1.3 và so sánh hiệu năng với RSA/ECC

Bài tập lớn môn An ninh mạng. Ngày đo: 2026-12-20. Số trong ngoặc vuông trỏ tới `docs/REFERENCES.md`.

## Tóm tắt

Đề tài đo hai chuẩn hậu lượng tử của NIST, ML-KEM và ML-DSA, trong TLS 1.3 và so với RSA, ECC trên cùng một máy. Có 60.000 full handshake thật trên 12 cấu hình, tất cả đều thành công.

1. **Đổi trao đổi khoá thì rẻ.** Thay X25519 bằng nhóm lai X25519MLKEM768 làm handshake chậm thêm 0,12 ms và thêm 2.264 byte.
2. **Đổi chữ ký mới đắt.** Thay ECDSA P-256 bằng ML-DSA-65 làm chậm thêm 0,64 ms và thêm 8.364 byte.
3. **So với RSA thì ngược lại.** Cấu hình hậu lượng tử hoàn toàn mất 1,06 ms, nhanh hơn RSA-3072 (1,82 ms) nhưng chậm hơn ECDSA P-256 (0,41 ms).
4. **Một phần lớn chênh lệch là do bản cài đặt.** Ký ML-DSA-65 mất 479 µs trong OpenSSL 3.5 (C thuần) nhưng chỉ 71 µs trong liboqs (AVX2).
5. **Thời gian ký ML-DSA dao động do thuật toán.** Số vòng lặp đếm được giải thích khoảng 99,9 % khác biệt thời gian giữa các thông điệp.

Khuyến nghị: triển khai **hybrid key exchange ngay**, chuyển chữ ký sang ML-DSA theo lộ trình riêng.

## 1. Tổng quan

TLS bảo vệ gần như mọi kết nối web. Nó dùng mật mã khoá công khai cho hai việc: thoả thuận khoá phiên và chứng minh danh tính server. Cả hai việc hiện dựa vào RSA và ECC, hai họ sẽ bị phá nếu có máy tính lượng tử đủ lớn. NIST đã ban hành ML-KEM (FIPS 203) và ML-DSA (FIPS 204) để thay thế [1][2].

Đề tài trả lời bằng số đo: thay thì tốn bao nhiêu, tốn ở đâu, và nên thay theo thứ tự nào.

## 2. Lý do chọn đề tài

- **Rủi ro đã bắt đầu từ bây giờ.** Dữ liệu bị ghi lại hôm nay có thể bị giải mã về sau (*Harvest Now, Decrypt Later*).
- **Chuẩn vừa hoàn thiện.** TLS 1.3 có bản mới RFC 9846 (7/2026) [3]; nhóm lai X25519MLKEM768 thành RFC 10024 (8/2026) [5]; OpenSSL có sẵn ML-KEM và ML-DSA từ bản 3.5.
- **Số liệu công bố khó áp dụng trực tiếp.** Bài [16] đo trên vi điều khiển 125 MHz, bài [17] tổng hợp từ nhiều nguồn không cùng phần cứng.

## 3. Mục tiêu và câu hỏi nghiên cứu

| | Câu hỏi | Trả lời ở |
|---|---|---|
| Q1 | Vì sao RSA/ECC mất an toàn trước máy tính lượng tử? | 4.1, 11.1 |
| Q2 | ML-KEM và ML-DSA giải quyết điều gì? | 4.2, 11.2 |
| Q3 | Tích hợp vào TLS 1.3 thế nào? | 4.3, 7, 11.3 |
| Q4 | Ưu và nhược điểm so với RSA/ECC? | 10, 11.4 |
| Q5 | Ảnh hưởng thế nào tới tốc độ, tài nguyên, dung lượng? | 10, 11.5 |
| Q6 | Hybrid có khả thi không? | 10.4, 11.6 |

Không đặt trước kết luận PQC nhanh hơn hay chậm hơn.

## 4. Cơ sở lý thuyết

Bản đầy đủ ở `docs/02_THEORETICAL_BACKGROUND.md`. Phần dưới là những gì cần để đọc kết quả.

### 4.1. Vì sao RSA và ECC mất an toàn

RSA dựa vào phân tích số nguyên lớn, ECC dựa vào logarit rời rạc trên đường cong. Cả hai quy về bài toán tìm chu kỳ, mà thuật toán Shor giải được trong thời gian đa thức trên máy lượng tử [18]. Tăng độ dài khoá không giải quyết được. Mật mã đối xứng như AES-256 không bị phá theo cách này.

Hai chỗ dùng trong TLS có độ gấp khác nhau:

- **Trao đổi khoá** bị tấn công hồi tố: bản ghi hôm nay có thể bị giải mã về sau. Cần thay sớm.
- **Chữ ký** không bị hồi tố: giả mạo trong tương lai không làm hỏng phiên đã kết thúc. Cần thay trước khi máy lượng tử xuất hiện.

### 4.2. ML-KEM và ML-DSA

Cả hai dựa trên **Module-LWE**: tìm bí mật **s** khi biết **A** và **b = A·s + e**, với **e** là nhiễu nhỏ. Chưa biết thuật toán hiệu quả nào, kể cả lượng tử, cho bài toán này [19][20]. Đây là giả thuyết được nghiên cứu kỹ, không phải chứng minh tuyệt đối.

| | ML-KEM | ML-DSA |
|---|---|---|
| Việc | Tạo bí mật chung | Ký, xác minh |
| Thay cho | ECDH, X25519 | RSA-PSS, ECDSA, Ed25519 |
| Không làm | Không mã hoá dữ liệu ứng dụng | Không tạo khoá chung |
| Đặc điểm hiệu năng | Thời gian ổn định | Thời gian ký ngẫu nhiên do rejection sampling |

**Rejection sampling:** ML-DSA tạo chữ ký ứng viên, nếu ứng viên có thể làm lộ khoá thì bỏ và làm lại. FIPS 204 cho số vòng kỳ vọng 4,25 / 5,1 / 3,85 với ML-DSA-44 / 65 / 87.

### 4.3. Vị trí trong TLS 1.3

```text
ClientHello   + key_share ─────────────▶        ← ML-KEM: public key
              ◀───────────── ServerHello + key_share   ← ML-KEM: ciphertext
              ◀───────────── {Certificate}             ← public key ML-DSA + chữ ký của CA
              ◀───────────── {CertificateVerify}       ← chữ ký ML-DSA
              ◀───────────── {Finished}
{Finished}    ─────────────▶
              ◀══ dữ liệu: AES-256-GCM ══▶      ← không dùng ML-KEM, ML-DSA
```

RSA không còn được dùng để trao đổi khoá trong TLS 1.3 vì thiếu forward secrecy, nhưng vẫn dùng để ký (RSA-PSS). Do đó RSA-OAEP trong đề tài chỉ là benchmark độc lập.

## 5. Nghiên cứu liên quan

Phân tích chi tiết ở `docs/03_LITERATURE_REVIEW.md`.

| Bài | Đóng góp dùng được | Không áp dụng được |
|---|---|---|
| [16] ML-KEM, ML-DSA trên Cortex-M0+ | Quy trình đo, phân vị nearest-rank, cảnh báo đánh giá thấp P99 khi mẫu nhỏ, mô hình thời gian theo số vòng lặp | Số mili giây và tỉ lệ "nhanh hơn 17 lần": khác kiến trúc và khác thư viện |
| [17] Khảo sát PQC | Bức tranh chung, lộ trình hybrid, bài học SIKE | Bảng số liệu: kích thước chữ ký ML-DSA-65 và 87 không khớp FIPS 204 |
| [24][25][26] PQC trong TLS | Cần xét cả mạng, không chỉ CPU | Không trích số liệu |

## 6. Phương pháp nghiên cứu

Chi tiết ở `docs/04_RESEARCH_METHODOLOGY.md`. Những quyết định chính:

- **Cùng thư viện, cùng API.** Mọi thuật toán chạy qua OpenSSL 3.5.10. liboqs (AVX2) chỉ là đối chứng.
- **So trọn một lượt thiết lập khoá,** không so Encaps với derive, vì hai phép khác ngữ nghĩa.
- **5 batch,** mỗi batch tiến trình mới, khoá mới, thứ tự xáo ngẫu nhiên, ghim P-core.
- **Không bỏ outlier.** Số liệu từng lần chạy được lưu.
- **Không cho fallback.** Từng handshake được kiểm tra nhóm khoá, chữ ký, chứng chỉ.
- **Chạy toàn bộ hai lần.** Báo cáo dùng lượt 2, lượt 1 để đối chiếu.

## 7. Kiến trúc hệ thống

```text
scripts/run.py ─┬─ tests/                    112 phép kiểm thử
                ├─ src/benchmark/runner.py ─┬─ bench_primitives (C): OpenSSL, liboqs
                │                           ├─ tls_bench (C): client ⇄ TCP ⇄ server
                │                           └─ python_layer: cryptography, liboqs-python
                └─ src/analysis ◀── results/raw ──▶ bảng, 14 biểu đồ
```

Client và server TLS là hai tiến trình riêng, dùng libssl, nối qua TCP trên localhost.

## 8. Chi tiết triển khai

Xem `TECHNICAL_REPORT.md`. Các điểm ảnh hưởng tới kết quả:

- Chứng chỉ X.509 v3 do CA gốc tự tạo ký, client xác minh chuỗi và tên máy. Server chỉ gửi chứng chỉ của nó.
- Cipher cố định `TLS_AES_256_GCM_SHA384`.
- Full handshake và session resumption đo riêng.
- Repository gốc được giữ lại. Hai lỗi đo quan trọng đã sửa: `s_time` làm tròn thời gian khiến handshake/giây bị báo thấp 8–28 %, và PQC với RSA/ECC bị đo bằng hai thư viện khác nhau (`docs/01_REPOSITORY_AUDIT.md`).

## 9. Môi trường thử nghiệm

| | |
|---|---|
| CPU | 12th Gen Intel(R) Core(TM) i7-1255U, ghim P-core |
| RAM | 15,3 GiB |
| Hệ điều hành | Ubuntu 24.04.5 LTS, kernel 7.0.0-44-generic |
| OpenSSL / liboqs | 3.5.10 / 0.17.0 |
| Trình biên dịch | gcc 13.3.0 |
| Python | 3.12.3 |
| Chế độ CPU | governor `powersave`, turbo bật, cắm điện |

Đầy đủ ở `results/SYSTEM_ENVIRONMENT.json`.

## 10. Kết quả thực nghiệm

Bảng đầy đủ ở `results/SUMMARY_TABLES.md`. Thời gian là trung vị.

### 10.1. Thiết lập khoá

| Trọn một lượt, hai bên | OpenSSL 3.5 (µs) | liboqs AVX2 (µs) | Byte truyền |
|---|---|---|---|
| X25519 | 93,1 | – | 64 |
| ECDH P-256 | 119,8 | – | 130 |
| ML-KEM-512 | 55,2 | 18,2 | 1.568 |
| **ML-KEM-768** | **78,8** | **28,9** | **2.272** |
| ML-KEM-1024 | 112,9 | 40,9 | 3.136 |
| X25519MLKEM768 (hybrid) | 177,0 | – | 2.336 |
| RSA-3072 OAEP, khoá tạm | 108.670 | – | – |

![Thời gian thiết lập khoá](../results/charts/fig02_key_establishment_time.png)

- ML-KEM-768 **không chậm hơn** X25519, cái giá nằm ở dung lượng: gấp khoảng 36 lần.
- Hybrid xấp xỉ tổng của hai thành phần (172 µs), đúng như kỳ vọng.
- RSA với khoá tạm chậm hơn khoảng 1.400 lần vì phải tìm số nguyên tố.

### 10.2. Chữ ký số

| | Ký (µs) | Ký, P99 (µs) | Xác minh (µs) | Public key (B) | Chữ ký (B) |
|---|---|---|---|---|---|
| RSA-3072-PSS | 1.293 | 1.704 | 29,6 | 422 | 384 |
| ECDSA P-256 | 16,9 | 20,6 | 50,5 | 65 | ≤ 72 |
| Ed25519 | 22,7 | 27,2 | 71,4 | 32 | 64 |
| **ML-DSA-65**, OpenSSL | **479** | 2.096 | **115** | 1.952 | 3.309 |
| ML-DSA-65, liboqs | 70,6 | 280 | 30,4 | 1.952 | 3.309 |

![Thời gian ký](../results/charts/fig03_signing_time.png)

- Trong cùng OpenSSL, ML-DSA-65 ký chậm hơn ECDSA P-256 khoảng 28 lần nhưng nhanh hơn RSA-3072 khoảng 2,7 lần.
- Với mã AVX2, khoảng cách với ECDSA còn khoảng 4 lần, và xác minh **nhanh hơn** ECDSA (30,4 so với 50,5 µs).
- Kích thước không phụ thuộc bản cài đặt: public key cộng chữ ký gấp khoảng 38 lần ECDSA P-256.

### 10.3. Rejection sampling

| | Số vòng TB đếm được | FIPS 204 | Mô hình thời gian ký (µs) | R² | CV khi ký | CV đối chứng |
|---|---|---|---|---|---|---|
| ML-DSA-44 | 4,36 ± 0,12 | 4,25 | 75 + 65,7·k | 0,9996 | 68,6 % | 2,7 % |
| ML-DSA-65 | 5,27 ± 0,16 | 5,10 | 114 + 91,2·k | 0,9992 | 71,6 % | 3,1 % |
| ML-DSA-87 | 3,96 ± 0,11 | 3,85 | 174 + 129,9·k | 0,9987 | 63,0 % | 2,9 % |

Số sau dấu ± là sai số chuẩn trên 1.000 thông điệp.

![Thời gian ký theo số vòng lặp](../results/charts/fig13_rejection_iterations.png)

Số vòng được đếm ở một bản cài đặt FIPS 204 độc lập cho ra chữ ký **trùng từng byte** với OpenSSL. Khi cố định cả khoá lẫn thông điệp ở chế độ deterministic, số vòng không đổi và CV rơi từ 63–72 % xuống còn 2,7–3,1 %. Vậy dao động đến từ thuật toán, không phải từ hệ điều hành.

### 10.4. Full handshake TLS 1.3

| ID | Khoá + xác thực | Trung vị (ms) | P99 (ms) | CPU server (ms) | Tổng byte |
|---|---|---|---|---|---|
| TLS-01 | X25519 + RSA-3072 | 1,82 | 2,25 | 1,56 | 2.057 |
| TLS-02 | X25519 + ECDSA-P256 | 0,41 | 0,46 | 0,15 | 1.089 |
| TLS-03 | ECDHE P-256 + ECDSA-P256 | 0,46 | 0,59 | 0,17 | 1.155 |
| TLS-04 | X25519MLKEM768 + RSA-3072 | 1,91 | 2,34 | 1,50 | 4.321 |
| TLS-05 | X25519MLKEM768 + ECDSA-P256 | 0,53 | 0,80 | 0,21 | 3.353 |
| TLS-06 | ML-KEM-768 + ML-DSA-65 | 1,06 | 3,01 | 0,70 | 11.653 |
| TLS-07 | X25519MLKEM768 + ML-DSA-65 | 1,15 | 3,19 | 0,73 | 11.717 |
| TLS-08 | X25519 + ML-DSA-65 | 1,05 | 3,01 | 0,70 | 9.453 |

TLS-08 là cấu hình đối chứng để tách chi phí, không phải phương án triển khai.

![Độ trễ handshake](../results/charts/fig08_tls_handshake_latency.png)

**Tách chi phí của từng thay đổi:**

| Thay đổi | Chênh lệch (ms) | KTC 95 % | Byte thêm |
|---|---|---|---|
| X25519 → X25519MLKEM768, chứng chỉ ECDSA | +0,12 | [0,11; 0,12] | 2.264 |
| ECDSA P-256 → ML-DSA-65, khoá X25519 | +0,64 | [0,63; 0,66] | 8.364 |
| RSA-3072 → ML-DSA-65, khoá X25519MLKEM768 | -0,77 | [-0,79; -0,75] | 7.396 |
| Cổ điển (ECDSA) → hậu lượng tử hoàn toàn | +0,64 | [0,62; 0,66] | 10.564 |

![Dung lượng handshake](../results/charts/fig09_tls_handshake_bytes.png)

### 10.5. Sau handshake

| | X25519 + ECDSA | Hybrid + ECDSA | ML-KEM-768 + ML-DSA-65 |
|---|---|---|---|
| Resumption, trung vị (ms) | 0,23 | 0,34 | 0,22 |
| Echo 1 KiB (µs) | 10,8 | 10,9 | 10,9 |
| Tải 1 MiB (µs) | 483 | 478 | 477 |

Khi kết nối đã mở, tốc độ không phụ thuộc vào PQC, vì dữ liệu chỉ dùng AES-256-GCM. Resumption bỏ qua chứng chỉ nên chi phí của ML-DSA biến mất.

### 10.6. Bộ nhớ

Một phép ký ML-DSA-65 cần khoảng 97 KiB bộ nhớ đỉnh, so với khoảng 10 KiB của ECDSA P-256 và 35 KiB của RSA-3072 (gồm cả sinh khoá). ML-KEM-768 cần khoảng 16 KiB. Trên máy tính hay server, các con số này không đáng kể; trên thiết bị nhúng thì đáng kể.

## 11. Phân tích và thảo luận

### 11.1. Q1: Vì sao RSA/ECC mất an toàn?

Vì thuật toán Shor giải bài toán nền tảng của chúng trong thời gian đa thức [18]. Đây là kết luận **từ lý thuyết**. Không phép đo nào ở đây chứng minh hay bác bỏ nó.

### 11.2. Q2: ML-KEM và ML-DSA giải quyết gì?

Chúng thay bài toán nền tảng bằng Module-LWE, chưa có thuật toán lượng tử hiệu quả nào được biết. ML-KEM xử lý rủi ro ghi lại rồi giải mã về sau; ML-DSA xử lý rủi ro mạo danh trong tương lai.

### 11.3. Q3: Tích hợp vào TLS 1.3 thế nào?

Không cần đổi trình tự thông điệp. ML-KEM nằm vừa trong `key_share`, ML-DSA nằm vừa trong `Certificate` và `CertificateVerify`. Kiểm thử xác nhận mọi cấu hình đều hoàn tất trong 1-RTT, không có HelloRetryRequest. Hai thay đổi độc lập, nên có thể triển khai từng phần.

### 11.4. Q4: Ưu và nhược điểm

| | Ưu | Nhược |
|---|---|---|
| ML-KEM-768 | Nhanh ngang hoặc hơn X25519, thời gian ổn định | Dữ liệu truyền gấp khoảng 36 lần |
| ML-DSA-65 | Nhanh hơn RSA-3072 khi ký; xác minh nhanh khi có AVX2 | Chữ ký và khoá rất lớn; P99 khi ký gấp 4,4 lần trung vị; tốn bộ nhớ hơn |

### 11.5. Q5: Nguyên nhân của chênh lệch trong TLS

Cộng các phép mật mã đo riêng lẻ rồi so với handshake thật:

| | Tổng phép mật mã (µs) | Handshake đo được (µs) | Phần còn lại (µs) |
|---|---|---|---|
| TLS-02 (X25519 + ECDSA) | 208 | 411 | 203 |
| TLS-05 (hybrid + ECDSA) | 274 | 530 | 256 |
| TLS-06 (ML-KEM + ML-DSA) | 771 | 1.063 | 292 |
| TLS-01 (X25519 + RSA-3072) | 1.442 | 1.825 | 383 |

Tổng gồm trao đổi khoá, một lần ký và hai lần xác minh. Phần còn lại là chi phí chung: phân tích X.509, băm, dẫn xuất khoá, AEAD, TCP và chuyển ngữ cảnh. Vậy chênh lệch giữa các cấu hình **chủ yếu do phép ký**.

**Hệ quả cho server.** Một nhân CPU xử lý được tối đa khoảng 6.700 handshake/giây với ECDSA, 4.800 với hybrid + ECDSA, 1.200 với hậu lượng tử hoàn toàn và 600 với RSA-3072. Đây là giá trị suy từ thời gian CPU, không phải kết quả thử tải đồng thời.

**Vai trò của bản cài đặt.** Nếu OpenSSL có ML-DSA nhanh như liboqs, TLS-06 sẽ tiết kiệm khoảng 580 µs, tức xuống gần mức của ECDSA. *Đây là ước tính từ phép đo riêng lẻ, chưa được kiểm chứng trong handshake.* Nói cách khác, độ trễ CPU có thể cải thiện bằng phần mềm, còn dung lượng thì không.

### 11.6. Q6: Hybrid có khả thi không?

**Có, trong điều kiện đã đo.** X25519MLKEM768 chỉ thêm 0,12 ms trên localhost, đã được chuẩn hoá (RFC 10024), và vẫn an toàn khi một trong hai thành phần bị phá [4]. Bỏ X25519 để dùng ML-KEM thuần chỉ tiết kiệm 0,09 ms, quá ít so với lớp bảo hiểm bị mất.

### 11.7. Kết luận hiệu năng khác kết luận an toàn

| Loại | Ví dụ | Căn cứ |
|---|---|---|
| Hiệu năng | "Hybrid chậm thêm 0,12 ms" | Số đo, chỉ đúng cho máy và phiên bản này |
| An toàn | "ML-KEM chống được tấn công lượng tử đã biết" | Tài liệu và chuẩn, không phải benchmark |

ML-DSA-65 ký nhanh hơn RSA-3072 không có nghĩa là an toàn hơn. Hai thuật toán cũng không cùng thang mức an toàn.

## 12. Ứng dụng thực tế

| Bối cảnh | Khuyến nghị | Căn cứ |
|---|---|---|
| Web, API, VPN có dữ liệu cần giữ kín nhiều năm | Bật X25519MLKEM768, giữ chứng chỉ ECDSA | Chi phí nhỏ, chặn rủi ro ghi lại rồi giải mã |
| Hệ thống nội bộ, CA riêng | Có thể thử ML-DSA | Kiểm soát được cả hai đầu |
| Web công khai | Chưa chuyển chữ ký | ML-DSA trong TLS vẫn là bản nháp IETF [7] |
| Server còn dùng RSA-3072 | Cân nhắc đổi sang ECDSA kèm hybrid | Giảm khoảng 8 lần CPU mỗi handshake |
| Dịch vụ mở nhiều kết nối ngắn | Bật session resumption | Bỏ qua toàn bộ chi phí ML-DSA |
| Hệ thống nhạy với độ trễ đuôi | Đặt ngân sách theo P99, không theo trung vị | P99 của TLS-06 là 3,01 ms, gấp 2,8 lần trung vị |

## 13. Hạn chế

1. **Localhost không có độ trễ và mất gói.** Đây là hạn chế lớn nhất. Cửa sổ TCP ban đầu phổ biến là khoảng 14.600 byte [33]. Server của TLS-06 gửi 10.236 byte nên vẫn vừa, nhưng thêm một chứng chỉ ML-DSA-65 trung gian (khoảng 5.571 byte) thì vượt, và có thể phải thêm một vòng đi về. *Đây là phép tính, chưa đo.*
2. **Một máy,** CPU di động, không khoá được xung nhịp vì không có quyền quản trị.
3. **OpenSSL 3.5 chưa tối ưu ML-DSA bằng AVX2,** nên kết quả TLS bất lợi cho ML-DSA so với tiềm năng.
4. **Không thử tải đồng thời,** không đo năng lượng và kênh kề.
5. **Mức an toàn giữa các cấu hình không tương đương.**
6. **Giải thích về số liệu Windows** của repository gốc là suy luận phù hợp bằng chứng, chưa kiểm chứng trên Windows.
7. **ML-KEM thuần và ML-DSA trong TLS** vẫn là bản nháp IETF; mã định danh có thể thay đổi.

## 14. Hướng phát triển

- Giả lập độ trễ và mất gói bằng `tc netem`, thêm CA trung gian, để đo phần hạn chế 1.
- Đo lại khi OpenSSL có ML-DSA tối ưu, hoặc nối liboqs vào TLS qua provider.
- Thử tải nhiều kết nối đồng thời.
- Thêm SLH-DSA, xác thực hai chiều, nén chứng chỉ.
- Lặp lại trên ARM và trên máy chủ.

## 15. Kết luận

Trong điều kiện đã đo, chi phí của mật mã hậu lượng tử trong TLS 1.3 **không chia đều**: thay trao đổi khoá chỉ thêm 0,12 ms, thay chữ ký chiếm phần lớn độ trễ và dung lượng tăng thêm. Thứ tự gấp về an toàn lại ngược với thứ tự tốn kém: trao đổi khoá cần thay trước và cũng rẻ hơn.

Vì vậy hybrid X25519MLKEM768 kèm chứng chỉ hiện có là bước đầu hợp lý. ML-DSA đã chạy được và nhanh hơn RSA-3072, nhưng việc chuyển chữ ký nên chờ chuẩn hoàn tất, bản cài đặt tối ưu hơn, và có số đo trên mạng thật.

## 16. Tài liệu tham khảo

Danh sách đầy đủ ở [`docs/REFERENCES.md`](../docs/REFERENCES.md). Nguồn chính: FIPS 203 [1], FIPS 204 [2], RFC 9846 [3], RFC 9954 [4], RFC 10024 [5], arXiv:2603.19340 [16], arXiv:2510.10436 [17], Shor 1997 [18].
