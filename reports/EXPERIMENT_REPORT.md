# Báo cáo thực nghiệm

Số liệu chính thức: lượt 2, 2026-12-20 16:14, kéo dài 8,9 phút, mã nguồn ở commit `b6d2398`. Bảng đầy đủ: `results/SUMMARY_TABLES.md`.

## 1. Khối lượng đo

| Nội dung | Số lượt | Thành công |
|---|---|---|
| Phép mật mã ở tầng C (OpenSSL và liboqs) | 741.200 | Tất cả; một lượt sai là chương trình dừng |
| Ký ML-DSA trong thí nghiệm ba điều kiện | 90.000 | Tất cả |
| Đếm vòng lặp | 3.000 thông điệp × 15 lần ký | 3.000/3.000 chữ ký trùng từng byte với bản tham chiếu |
| Full handshake TLS 1.3 | 60.000 | 60.000 |
| Session resumption | 30.000 | 30.000 |
| Kết nối có dữ liệu ứng dụng | 12.000 | 12.000 |
| Tầng Python | 92.500 | Tất cả |

## 2. Điều kiện đo

12th Gen Intel(R) Core(TM) i7-1255U, Ubuntu 24.04.5 LTS, OpenSSL 3.5.10, liboqs 0.17.0, gcc 13.3.0. Phép mật mã ghim CPU 2; TLS client CPU 0, server CPU 2, là hai P-core vật lý khác nhau. Tải nền trước khi đo: 0,70. Nhiệt độ: 63 °C lúc bắt đầu, 61 °C lúc kết thúc.

## 3. Sinh khoá

![Sinh khoá](../results/charts/fig01_keygen_time.png)

ML-KEM và ML-DSA sinh khoá trong vài chục đến gần hai trăm micro giây, cùng bậc với ECC. RSA cần hàng chục đến hàng trăm mili giây và dao động mạnh, vì số lần thử số nguyên tố là ngẫu nhiên.

## 4. Thiết lập khoá

![Thiết lập khoá](../results/charts/fig02_key_establishment_time.png)

Mỗi chấm là trung vị của trọn một lượt, gồm việc của cả hai bên. RSA có hai dòng: *khoá tạm* có forward secrecy, *khoá dùng lại* thì không. Nếu chỉ nhìn dòng thứ hai, RSA-3072 mất 1,35 ms, nhưng đó không phải cách làm tương đương với X25519 hay ML-KEM trong TLS 1.3.

## 5. Ký và xác minh

![Ký](../results/charts/fig03_signing_time.png)

![Xác minh](../results/charts/fig04_verification_time.png)

Vạch của ML-DSA dài hơn hẳn các thuật toán khác: đó là rejection sampling. Xác minh thì ổn định vì không có vòng lặp ngẫu nhiên.

## 6. Kích thước

![Kích thước khoá](../results/charts/fig05_key_sizes.png)

![Kích thước chữ ký](../results/charts/fig06_signature_sizes.png)

Kích thước đo được của ML-KEM và ML-DSA khớp hoàn toàn với bảng 3 của FIPS 203 và bảng 2 của FIPS 204.

## 7. Dao động khi ký ML-DSA

![Phân phối](../results/charts/fig07_mldsa_signing_distribution.png)

Các cụm cách đều nhau, mỗi cụm ứng với một số vòng lặp.

![Số vòng lặp](../results/charts/fig13_rejection_iterations.png)

| | Trung vị (µs) | P95 | P99 | Lớn nhất đã thấy | P99 / trung vị |
|---|---|---|---|---|---|
| ML-DSA-44 | 274 | 859 | 1.274 | 2.530 | 4,7 |
| ML-DSA-65 | 477 | 1.450 | 2.135 | 4.239 | 4,5 |
| ML-DSA-87 | 562 | 1.589 | 2.264 | 3.931 | 4,0 |

Đây là 10.000 chữ ký của riêng thí nghiệm này, nên lệch vài phần trăm so với bảng ký chung.

Số vòng lặp có phù hợp với phân phối hình học của FIPS 204 không? Kiểm định χ² cho p = 0,051 / 0,141 / 0,844. Không có trường hợp nào bị bác bỏ ở mức 5 %, nhưng ML-DSA-44 **sát ngưỡng**. Số vòng trung bình của nó chỉ lệch 0,8 sai số chuẩn so với FIPS 204, nên chưa có căn cứ nói rằng có sai lệch thật. Cần thêm thông điệp để kết luận chắc hơn.

## 8. TLS 1.3

![Độ trễ](../results/charts/fig08_tls_handshake_latency.png)

![Dung lượng](../results/charts/fig09_tls_handshake_bytes.png)

![CPU và bộ nhớ](../results/charts/fig10_cpu_memory.png)

![So sánh ba nhóm](../results/charts/fig11_classical_hybrid_pqc.png)

![Độ trễ và dung lượng](../results/charts/fig12_latency_vs_bytes.png)

Với hậu lượng tử hoàn toàn (TLS-06), chứng chỉ và chữ ký chiếm 76 % dung lượng handshake.

## 9. Ảnh hưởng của bản cài đặt

![Bản cài đặt](../results/charts/fig14_implementation_effect.png)

| | OpenSSL 3.5, C thuần (µs) | liboqs, AVX2 (µs) | Chênh |
|---|---|---|---|
| ML-KEM-768, một lượt | 78,8 | 28,9 | 2,7× |
| ML-DSA-65, ký | 479 | 70,6 | 6,8× |
| ML-DSA-65, xác minh | 115 | 30,4 | 3,8× |

Cùng thuật toán, cùng máy mà chênh tới 6,8 lần. Vì vậy mọi phát biểu dạng "ML-DSA chậm hơn X bao nhiêu lần" phải ghi kèm thư viện. Một phần nhỏ chênh lệch đến từ lớp gọi EVP của OpenSSL.

Gọi qua Python thêm vài đến vài chục micro giây mỗi phép. Phần này đáng kể với phép nhanh như ML-KEM, không đáng kể với RSA.

## 10. Độ lặp lại

Toàn bộ thí nghiệm chạy hai lần. So trung vị của lượt 2 với lượt 1:

| Nhóm | Số phép | Lệch điển hình | Lệch lớn nhất |
|---|---|---|---|
| Phép mật mã ở tầng C, trừ các phép có sinh khoá RSA | 74 | 0,2 % | 3,3 % (ML-DSA-87 verify, liboqs) |
| Các phép có sinh khoá RSA (200 mẫu) | 6 | 3,6 % | 5,9 % |
| Full handshake | 12 | 0,3 % | 2,6 % (TLS-06) |

Sinh khoá RSA lệch nhiều vì là tìm kiếm ngẫu nhiên và ít mẫu; chỉ nên dùng để biết bậc độ lớn. Những chênh lệch TLS được dùng để kết luận cũng lặp lại:

| Chênh lệch trung vị (ms) | Lượt 1 | Lượt 2 |
|---|---|---|
| TLS-02 → TLS-05 | 0,118 | 0,120 |
| TLS-02 → TLS-08 | 0,637 | 0,643 |
| TLS-04 → TLS-07 | -0,771 | -0,772 |
| TLS-02 → TLS-06 | 0,619 | 0,642 |

Hai lượt chạy trên cùng một máy trong cùng một buổi, nên chỉ cho thấy phép đo ổn định, không cho thấy kết quả sẽ giống trên máy khác.

## 11. Phép đo đã bị loại và lý do

| Phép đo | Lý do | Thay bằng |
|---|---|---|
| Echo 1 KiB ở lượt 1 | Bấm giờ đúng lượt đầu, lúc server còn xử lý `Finished`; kết quả lệch 13–44 µs tuỳ cấu hình | Đo sau khi kết nối ổn định: 10,8–10,9 µs ở cả 12 cấu hình |
| `openssl s_time` của bản gốc | Làm tròn thời gian lên giây nguyên | Bấm giờ từng handshake |

Không có mẫu nào bị loại vì là outlier.

## 12. Không đo được

| Đại lượng | Trạng thái | Lý do |
|---|---|---|
| Số chu kỳ CPU | N/A | `perf_event_paranoid` chặn, cần quyền quản trị |
| P99 của sinh khoá RSA | N/A | 200 mẫu không đủ |
| Số vòng lặp bên trong OpenSSL và liboqs | N/A | Thư viện không công bố; đếm ở bản tham chiếu |
| Độ trễ mạng thật, tải đồng thời, năng lượng, kênh kề | Không đo | Ngoài phạm vi, xem mục 13 của `RESEARCH_REPORT.md` |
| Chạy trực tiếp trên Windows | Không đo | Không có máy Windows khi thực hiện |
