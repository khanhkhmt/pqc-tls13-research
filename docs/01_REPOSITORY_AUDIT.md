# Kiểm định repository gốc

| | |
|---|---|
| Nguồn | https://github.com/kn4123/pqc-tls13-research |
| Commit được kiểm định | `c2fc41704795ac122609aebd58b945ab7570a096` (12/12/2026) |
| Giấy phép | MIT, giữ nguyên |
| Ngày kiểm định | 20/12/2026 |

Repository gốc được giữ ở remote `upstream`; địa chỉ push của remote này đã bị vô hiệu hoá. Toàn bộ lịch sử commit và tên tác giả ban đầu được giữ nguyên.

## 1. Repository gốc có gì

Một notebook duy nhất (11 cell) chạy trên Windows, kèm `libs/oqs.dll`, bốn file CSV, sáu biểu đồ và một bảng tổng hợp.

| Chức năng | Tình trạng |
|---|---|
| ML-KEM-512/768/1024, X25519, ECDH P-256/P-384, RSA-OAEP | Có |
| ML-DSA-44/65/87, Ed25519, ECDSA, RSA-PSS | Có |
| TLS 1.3 thật bằng `openssl s_server` / `s_client` / `s_time` | Có, 7 kịch bản |
| Biểu đồ 300 DPI, bảng tổng hợp | Có |
| Kiểm thử tự động | Không có |
| Số liệu thô từng lần chạy | Chỉ có cho thao tác ký |
| Ghi lại môi trường đo, ghim phiên bản thư viện | Không có |
| P99, giá trị nhỏ nhất/lớn nhất | Không có |
| Session resumption, dữ liệu ứng dụng, CPU, bộ nhớ | Không có |
| Các cấu hình P-256, hybrid + RSA, hybrid + ML-DSA | Không có |

Phần nền tảng là đúng: thuật toán lấy từ thư viện chuẩn chứ không tự viết, handshake là TLS 1.3 thật, chứng chỉ có CA và được xác minh. Những điểm này được giữ lại.

## 2. Chạy baseline trên máy hiện tại

| Lần | Cách chạy | Kết quả |
|---|---|---|
| 1 | Nguyên trạng trên Ubuntu 24.04 | **Lỗi.** Notebook yêu cầu `oqs.dll` của Windows; `liboqs-python` không tìm thấy thư viện Linux và thử tự biên dịch nhưng thiếu OpenSSL dev |
| 2 | Không sửa code, chỉ trỏ biến môi trường sang OpenSSL 3.5.10 và liboqs 0.17.0 đã build | Chạy hết trong 75 giây |

Kết quả lần 2 nằm ở `results/baseline/rerun_ubuntu_intel/`, kết quả gốc của nhóm nằm ở `results/baseline/original_windows_amd/`. Cả hai chỉ dùng để đối chiếu, **không** được dùng làm kết quả của nghiên cứu này.

## 3. Lỗi và điểm yếu đã phát hiện

### 3.1. Ảnh hưởng trực tiếp đến kết luận

**A1. Đồng hồ của `s_time` sai lệch 8–28 %.** Notebook tính độ trễ bằng `connections / real seconds`, trong khi `s_time` in số giây đã làm tròn lên thành số nguyên. Kiểm tra bằng đồng hồ ngoài, 8 lần chạy `-time 2` (`results/baseline/s_time_clock_check.csv`): chương trình luôn báo 3 giây, thời gian thật từ 2,16 đến 2,75 giây. Vì vậy handshake/giây bị báo thấp và mức lệch thay đổi ngẫu nhiên theo thời điểm bắt đầu. Cột `std_ms` của bản gốc thực chất đo sai số làm tròn này giữa ba lượt chạy, không phải độ dao động của handshake.

**A2. So sánh hai thư viện chứ không phải hai thuật toán.** PQC chạy qua liboqs (mã AVX2, gọi bằng ctypes), còn RSA/ECC chạy qua `cryptography` (OpenSSL đóng gói riêng, gọi bằng Rust). Lớp gọi và mức tối ưu khác nhau nên không thể quy chênh lệch cho thuật toán.

**A3. Số liệu ML-KEM trên Windows có dấu hiệu bị chi phối bởi bộ sinh số ngẫu nhiên.** Bản gốc ghi ML-KEM-768 Encaps 205 µs nhưng Decaps chỉ 67 µs. Theo FIPS 203, Decaps phải giải mã rồi mã hoá lại để so sánh, nên phải tốn hơn Encaps. Khác biệt còn lại là KeyGen và Encaps cần số ngẫu nhiên, Decaps thì không. `oqs.dll` nhập hàm `CryptAcquireContextA` và `CryptGenRandom`, một giao diện sinh số ngẫu nhiên cũ của Windows có bước khởi tạo tốn kém. Chạy lại cùng notebook trên Ubuntu, thứ tự trở về đúng như lý thuyết: Encaps 11,6 µs, Decaps 13,2 µs. *Đây là giải thích phù hợp với bằng chứng, chưa được kiểm chứng trực tiếp trên máy Windows.*

**A4. ECDH/ECDSA P-384 chậm bất thường** (Windows: sinh khoá 1.400 µs, Ubuntu: 85 µs). OpenSSL có mã P-384 tối ưu 64 bit nhưng phải bật cờ `enable-ec_nistp_64_gcc_128`, và cờ này cần kiểu `__int128` mà trình biên dịch của Microsoft không có. Nhiều khả năng đây là khác biệt bản build, không phải tính chất của P-384. *Chưa kiểm chứng trên Windows.*

### 3.2. Lỗi kỹ thuật

| Mã | Vấn đề | Xử lý |
|---|---|---|
| B1 | RSA-PSS dùng salt dài tối đa (`MAX_LENGTH`); TLS 1.3 quy định salt dài bằng giá trị băm | Dùng `DIGEST_LENGTH` |
| B2 | Thông điệp "mô phỏng CertificateVerify" dài 98 byte, thiếu 64 byte `0x20` mở đầu (RFC 9846, mục 4.5.2) | Dùng đúng 130 byte |
| B3 | Chỉ kiểm tra tính đúng của ML-KEM; ECDH và RSA không so bí mật chung của hai bên | Kiểm tra ở mọi lượt đo |
| B4 | Không có phép thử âm cho chữ ký (sửa dữ liệu, sửa chữ ký, sai khoá) | Thêm kiểm thử |
| B5 | Không đọc lại nhóm khoá và thuật toán chữ ký đã đàm phán, nên không chứng minh được là không fallback | Kiểm tra từng handshake |
| B6 | 500 mẫu, 1 lượt, không ghim CPU; RSA ký 200 mẫu, sinh khoá 20 mẫu | 5 batch độc lập, ghim P-core, 10.000 mẫu |
| B7 | Quy CV của ML-DSA cho rejection sampling nhưng không có đối chứng; cùng lần đo đó RSA có CV 22–26 % và ECDH sinh khoá 134 %, tức nhiễu hệ thống rất lớn | Thí nghiệm ba điều kiện và đếm vòng lặp |
| B8 | Nhãn "NIST L3 (192-bit)" | FIPS 203/204 nói rõ mức an toàn không quy về một con số bit; đổi thành "NIST Category 3" |
| B9 | Cột trên thang log không có gốc 0 nên chiều dài cột vô nghĩa | Dùng biểu đồ chấm |
| B10 | `requirements.txt` chỉ ghi `>=` | Ghim phiên bản |

### 3.3. Kết quả gốc có dùng được không

- **Kích thước khoá, ciphertext, chữ ký:** đúng, khớp FIPS 203/204 và khớp kết quả đo lại.
- **Dung lượng handshake:** đúng về cách đếm. Với ML-KEM-768 + ML-DSA-65, server gửi 10.242 byte ở notebook gốc và 10.236 byte ở chương trình đo mới; 6 byte chênh đúng bằng chênh lệch độ dài hai chứng chỉ (5.577 và 5.571). Chiều client lệch 24 byte, phù hợp với việc `s_client` quảng bá nhiều thuật toán hơn.
- **Thời gian:** không dùng để kết luận, vì các lý do A1–A4.

## 4. Kế thừa, chỉnh sửa và phát triển mới

| Loại | Nội dung |
|---|---|
| **Kế thừa nguyên vẹn** | `notebooks/legacy_windows/` (notebook và DLL, chỉ đổi vị trí), `results/baseline/original_windows_amd/`, `LICENSE` |
| **Kế thừa ý tưởng, viết lại** | Danh sách thuật toán, cấu hình X.509, bảy kịch bản TLS gốc (năm kịch bản trùng hoặc tương đương nằm trong TLS-01…12), bảng và biểu đồ tổng hợp |
| **Phát triển mới** | `src/benchmark/native/` (chương trình đo C), `src/classical`, `src/pqc`, `src/tls`, `src/analysis`, `tests/`, `scripts/`, thí nghiệm rejection sampling, đo resumption, dữ liệu ứng dụng, CPU và bộ nhớ, toàn bộ `docs/` và `reports/` |

Phần đo phải viết lại bằng C vì hai lỗi A1 và A2 nằm ở chính công cụ đo: `s_time` không cho độ trễ từng handshake, và hai thư viện Python khác nhau không thể cho phép so công bằng. Notebook gốc vẫn chạy được trên Windows như trước.
