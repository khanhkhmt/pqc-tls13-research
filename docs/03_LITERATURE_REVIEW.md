# Tổng quan tài liệu

Hai bài báo được giao đã được đọc toàn văn. Phần nhận xét phản biện là của nhóm thực hiện.

## 1. Chhetri và cộng sự, ML-KEM và ML-DSA trên ARM Cortex-M0+ [16]

| | |
|---|---|
| **Câu hỏi** | Vi điều khiển 32 bit yếu nhất có chạy nổi hai chuẩn mới không, và thời gian ký của ML-DSA dao động ra sao? |
| **Môi trường** | RP2040 (Raspberry Pi Pico), Cortex-M0+ 125 MHz, 264 KB SRAM, PQClean C tham chiếu, không hệ điều hành |
| **Phương pháp** | Ba đợt đo độc lập. Đợt A: 30 lần mỗi thao tác, 100 lần ký. Đợt B: 1.000 và 10.000 lần ký với bộ đo viết lại. Đợt C: so hai bo mạch bằng kiểm định tương đương (TOST) biên ±1 % |
| **Đo bộ nhớ** | Tô mẫu vùng stack rồi tìm điểm bị ghi đè sâu nhất |

**Kết quả chính**

- ML-KEM-512 trọn một lượt: 35,7 ms, so với 617 ms của ECDH P-256 (mbedTLS). Tác giả nhấn mạnh đây là so *hai thư viện*, không phải hai thuật toán.
- Ký ML-DSA có CV 66,0–73,5 %. Với ML-DSA-44, P99 là 584 ms khi đo 10.000 lần, nhưng chỉ 489 ms khi đo 100 lần.
- Thời gian ký là hàm bậc nhất của số vòng lặp: phần cố định 51,2 ms cộng 28,9 ms mỗi vòng.
- Thay đổi mức tối ưu khi biên dịch làm lệch 4,3–15,8 %, lớn hơn nhiều so với khác biệt giữa hai con chip (tối đa 0,075 %).

**Hạn chế do tác giả nêu:** chỉ dùng mã C tham chiếu, không đo giao thức mạng, năng lượng chỉ là ước lượng từ datasheet, chưa đo chế độ deterministic.

**Áp dụng vào đề tài này**

| Học được | Cách dùng |
|---|---|
| Ước lượng đuôi từ mẫu nhỏ bị thấp | Ký ML-DSA 10.000 lần mỗi tham số, luôn ghi số mẫu cạnh P99 |
| Phân vị nearest-rank | Dùng cùng quy ước |
| Build ảnh hưởng hơn phần cứng | Ghi trình biên dịch, cờ, phiên bản; đo thêm bản cài đặt thứ hai |
| Đo stack bằng tô mẫu | Dùng lại, bổ sung đo heap |
| Mô hình thời gian = cố định + k · vòng lặp | Kiểm chứng trên x86 bằng cách đếm vòng lặp, không suy từ thời gian |
| Chưa đo chế độ deterministic | Dùng làm điều kiện đối chứng |

**Nhận xét phản biện**

- **Không được mang số mili giây của bài này sang máy tính cá nhân.** Cortex-M0+ không có phép nhân 64 bit, không có SIMD. Cả tỉ lệ "nhanh hơn 17 lần" cũng không chuyển được, vì trên x86-64 ECC có mã tối ưu riêng.
- Tác giả cho biết trên máy x86 phương pháp suy số vòng từ đồng hồ bị nhiễu tới mức phải từ chối trả lời. Vì vậy đề tài này chọn cách đếm ở bản cài đặt tham chiếu.
- Bài viết NIST đã công bố FIPS 206 (FN-DSA) năm 2025. Trang dự án PQC của NIST khi tra ngày 20/12/2026 vẫn ghi Falcon đang được chuẩn hoá. Đề tài không dùng nhận định này.

## 2. Chhetri và cộng sự, khảo sát mật mã hậu lượng tử [17]

| | |
|---|---|
| **Câu hỏi** | Bức tranh chung của PQC: các họ thuật toán, hiệu năng, triển khai, lộ trình chuyển đổi |
| **Phương pháp** | Khảo sát tài liệu, không có thực nghiệm mới |
| **Môi trường** | Bảng hiệu năng tổng hợp từ nhiều nguồn, **không ghi phần cứng thống nhất** |

**Nội dung dùng được**

- Phân loại sáu họ; lưới dẫn đầu nhờ cân bằng tốc độ và kích thước.
- Chứng chỉ và chữ ký lớn mới là trở ngại chính khi đưa PQC vào TLS, không phải KEM (mục 6.1).
- Đề cao crypto-agility và lộ trình hybrid (mục 6).
- Bài học từ SIKE và Rainbow: ứng viên được kỳ vọng vẫn có thể bị phá (mục 3.4, 3.5).

**Nhận xét phản biện.** Khi đối chiếu với FIPS và với phép đo, có vài chỗ không nên trích lại:

| Trong bài | Vấn đề |
|---|---|
| Bảng 2: chữ ký ML-DSA-65 là 3.293 byte, ML-DSA-87 là 4.595 byte | FIPS 204 [2, bảng 2] ghi 3.309 và 4.627. Số trong bài nhiều khả năng là của bản Dilithium trước chuẩn |
| Mục 4.1: ML-DSA có "public key 2.592 byte và chữ ký 3.309 byte" | Ghép public key của ML-DSA-87 với chữ ký của ML-DSA-65 |
| Bảng 1: xếp CROSS và LESS vào họ đa biến | Hai lược đồ này dựa trên mã sửa lỗi |
| Mục 3.1: ML-KEM-512 nhanh khoảng ba lần X25519 | Không ghi nền tảng và bản cài đặt. Đề tài này kiểm tra lại và thấy tỉ lệ phụ thuộc mạnh vào bản cài đặt |
| Mục 5.2: chi phí handshake tăng dưới 35 % | Không nêu rõ cấu hình; không dùng làm mốc so sánh |

Bài này dùng tốt để có bối cảnh, còn số liệu phải lấy từ chuẩn hoặc tự đo.

## 3. Nghiên cứu liên quan về PQC trong TLS

| Nghiên cứu | Chủ đề | Liên hệ |
|---|---|---|
| Stebila, Mosca [27] | Dự án Open Quantum Safe | Nguồn gốc của liboqs dùng trong đề tài |
| Paquin, Stebila, Tamvada [24] | Khung đo PQC trong TLS, có giả lập điều kiện mạng | Gợi ý hướng mở rộng: giả lập độ trễ và mất gói |
| Sikeridis và cộng sự [25] | Xác thực hậu lượng tử trong TLS 1.3 | Tách riêng chi phí xác thực |
| Kampanakis, Childs-Klein [26] | Ảnh hưởng của handshake lớn tới thời gian nhận đủ dữ liệu | Nhắc rằng chỉ nhìn độ trễ handshake là chưa đủ |
| Schwabe, Stebila, Wiggers [28] | KEMTLS: xác thực bằng KEM thay chữ ký | Hướng giảm kích thước do chữ ký |

## 4. Khoảng trống đề tài nhắm tới

Đề tài không tuyên bố đóng góp mới cho cộng đồng nghiên cứu. Phạm vi là một thực nghiệm kiểm chứng được ở cấp môn học, bổ sung so với repository gốc ba điểm:

1. So mọi thuật toán qua **cùng một thư viện và cùng API**, rồi mới đối chứng bằng thư viện thứ hai.
2. Thiết kế lưới 2 nhóm khoá × 3 kiểu xác thực để **tách** chi phí trao đổi khoá khỏi chi phí chữ ký.
3. Giải thích dao động khi ký bằng **số vòng lặp đếm được**, không chỉ bằng suy đoán từ CV.
