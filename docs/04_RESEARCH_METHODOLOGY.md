# Phương pháp nghiên cứu

## 1. Câu hỏi và cách trả lời

| Câu hỏi | Bằng chứng |
|---|---|
| RSA/ECC có nguy cơ gì trước máy tính lượng tử? | Tài liệu (`docs/02_THEORETICAL_BACKGROUND.md`), không trả lời bằng benchmark |
| PQC tốn bao nhiêu thời gian, bộ nhớ, băng thông so với RSA/ECC? | Module A, B |
| Vì sao thời gian ký ML-DSA dao động? | Thí nghiệm ba điều kiện và đếm vòng lặp |
| Đưa vào TLS 1.3 thì tổng chi phí thay đổi thế nào, do trao đổi khoá hay do chữ ký? | Module C, lưới 2 × 3 |
| Hybrid có khả thi không? | So TLS-05 với TLS-02, TLS-04 với TLS-01, TLS-07 với TLS-08 |

Không đặt giả thuyết trước rằng PQC nhanh hơn hay chậm hơn.

## 2. Nguyên tắc so sánh công bằng

### 2.1. Một thư viện, một API

Mọi thuật toán, cổ điển lẫn hậu lượng tử, chạy qua giao diện EVP của **cùng một** bản OpenSSL 3.5.10, cùng trình biên dịch, cùng đồng hồ. Đó cũng là thư viện chạy TLS, nên số liệu thuật toán và số liệu handshake nhất quán với nhau.

Trong OpenSSL 3.5, ML-KEM và ML-DSA viết bằng C thuần, còn X25519, P-256 và RSA có hợp ngữ tối ưu. Vì vậy có thêm **liboqs 0.17.0** (mã AVX2) làm đối chứng. Kết luận nào chỉ đúng với một trong hai bản thì phải nói rõ là do bản cài đặt.

Tầng thứ ba là **Python** (`cryptography`, `liboqs-python`), cho biết chi phí một ứng dụng Python thực sự thấy. Không dùng tầng này để kết luận về thuật toán.

### 2.2. So theo vai trò, không so theo tên phép

Encaps, derive và OAEP-encrypt không cùng ngữ nghĩa. Phép so sánh hợp lý là **trọn một lượt thiết lập khoá**:

| Vai trò | KEM | (EC)DH | RSA-OAEP |
|---|---|---|---|
| Client khởi tạo | KeyGen | KeyGen | KeyGen |
| Server xử lý | Encaps | KeyGen + Derive | Encrypt(bí mật ngẫu nhiên) |
| Client hoàn tất | Decaps | Derive | Decrypt |

Tổng thời gian gồm cả mã hoá và giải mã public key như TLS thực hiện. RSA có hai dòng: *khoá tạm* (sinh khoá mỗi lượt, có forward secrecy) và *khoá dùng lại* (không có forward secrecy, là cách RSA từng được dùng trong TLS 1.2).

### 2.3. Mức an toàn

Chỉ ghi mức do NIST công bố. Mức "128 bit" của RSA-3072 và X25519 là trước máy tính cổ điển; "Category 1/3/5" là thang riêng cho PQC. Hai thang không quy đổi được cho nhau nên không có cặp nào được gọi là "tương đương".

## 3. Quy trình đo

| Yếu tố | Cách làm |
|---|---|
| Đồng hồ | `CLOCK_MONOTONIC_RAW`, đọc ngay trước và sau phép cần đo |
| CPU | i7-1255U có P-core và E-core khác tốc độ. Phép mật mã ghim vào một P-core. Client và server TLS ghim vào hai P-core vật lý khác nhau |
| Warm-up | 100 lượt (phép mật mã), 50 handshake (TLS), không ghi vào kết quả |
| Batch | 5 batch. Mỗi batch là tiến trình mới với khoá mới |
| Thứ tự | Xáo trộn ngẫu nhiên trong từng batch, seed cố định, để nhiệt độ và xung nhịp không dồn vào một thuật toán |
| Số mẫu | Xem bảng dưới |
| Kiểm tra trong lúc đo | Mọi lượt đều được kiểm tra đúng/sai *ngoài* vùng bấm giờ. Sai một lần là chương trình dừng |
| Outlier | Không loại bỏ. Dữ liệu từng lần chạy nằm trong `results/raw/` |
| Nhiễu nền | Ghi tải, nhiệt độ, xung nhịp trước mỗi batch (`*_batches.csv`) |

| Thí nghiệm | Mẫu mỗi batch | Tổng |
|---|---|---|
| Phép mật mã | 2.000 | 10.000 |
| Sinh khoá RSA và lượt RSA khoá tạm | 40 | 200 |
| Ký ML-DSA, mỗi điều kiện | 2.000 | 10.000 |
| Đếm vòng lặp, mỗi tham số | – | 1.000 thông điệp × 15 lần ký |
| Full handshake, mỗi cấu hình | 1.000 | 5.000 |
| Resumption, mỗi cấu hình | 500 | 2.500 |
| Dữ liệu ứng dụng, mỗi cấu hình | 200 | 1.000 |
| Tầng Python | 400 (sinh khoá RSA: 10) | 2.000 (50) |

Sinh khoá RSA được đo ít hơn vì mỗi lần mất 30–150 ms và bản chất là tìm kiếm ngẫu nhiên. 200 mẫu đủ để biết bậc độ lớn, không đủ cho P99, nên bảng ghi N/A ở cột đó.

## 4. TLS 1.3

Client và server là hai tiến trình dùng libssl, nối qua TCP trên 127.0.0.1. Đây là handshake thật, không giả lập.

**Giữ cố định:** TLS 1.3, `TLS_AES_256_GCM_SHA384`, TCP_NODELAY, chuỗi chứng chỉ một CA gốc, client xác minh chứng chỉ và tên máy, server chỉ gửi chứng chỉ của nó, không nén chứng chỉ, không xác thực client.

**Chống fallback.** Mỗi bên chỉ được cấu hình đúng một nhóm khoá và một thuật toán CertificateVerify. Sau mỗi handshake, chương trình đọc lại phiên bản, nhóm khoá, cipher suite, thuật toán CertificateVerify, kết quả xác minh chứng chỉ và trạng thái resumption. Lệch bất kỳ mục nào thì lượt đó bị tính là thất bại. Kiểm thử còn đọc mã thuật toán trực tiếp từ byte của CertificateVerify và xác nhận trình tự thông điệp đúng 1-RTT, không có HelloRetryRequest.

| Đại lượng | Định nghĩa |
|---|---|
| Độ trễ handshake | Từ lúc gọi `SSL_connect` đến khi trả về, phía client, không gồm bắt tay TCP |
| Handshake/giây tuần tự | 1 / (trung bình TCP connect + trung bình handshake), một kết nối tại một thời điểm |
| Handshake/giây CPU của server | 1 / trung bình CPU server mỗi handshake. Là trần lý thuyết của một nhân, không phải kết quả thử tải đồng thời |
| Byte | Bộ đếm BIO phía client, gồm header bản ghi TLS, không gồm TCP/IP |
| CPU | `CLOCK_PROCESS_CPUTIME_ID` của từng tiến trình |
| Echo 1 KiB | Trung vị 50 lượt gửi–nhận trên mỗi kết nối, sau khi bỏ lượt đầu và 10 lượt ổn định. Lượt đầu được ghi riêng |
| Tải 1 MiB | Từ lúc client yêu cầu đến khi nhận đủ |

**Cấu hình.** TLS-01 đến TLS-07 theo đề bài. Bổ sung:

- TLS-08 (X25519 + ML-DSA-65) để đủ lưới 2 nhóm khoá × 3 kiểu xác thực. Đây là cấu hình **đối chứng**, không phải hybrid và không nên triển khai: khoá phiên chỉ dựa vào X25519 nên vẫn bị ghi lại rồi giải mã về sau.
- TLS-09, TLS-10 dùng RSA-2048 vì còn phổ biến. TLS-01 và TLS-04 dùng RSA-3072 để cùng mức ~128 bit với X25519 và P-256.
- TLS-11, TLS-12 là hai kịch bản hậu lượng tử ở mức 1–2 và mức 5 của repository gốc.

## 5. Rejection sampling

OpenSSL và liboqs không công bố số vòng lặp. Đề tài không suy con số này từ thời gian mà đếm như sau:

1. OpenSSL ký ở chế độ deterministic, mỗi thông điệp 15 lần, lấy trung vị thời gian.
2. `dilithium-py`, một bản cài đặt FIPS 204 độc lập bằng Python, ký lại cùng khoá và cùng thông điệp. Số vòng được đếm ở đây.
3. Chỉ chấp nhận khi hai chữ ký **trùng từng byte**. Chữ ký phụ thuộc bộ đếm của vòng cuối, nên trùng chữ ký nghĩa là hai bên dừng ở cùng một vòng.

Ba điều kiện để tách nguyên nhân:

| Điều kiện | Số vòng có đổi giữa các lần? | Cho biết |
|---|---|---|
| Hedged, cùng thông điệp | Có | Dao động trong thực tế |
| Deterministic, đổi thông điệp | Có | Dao động không do số ngẫu nhiên hedged |
| Deterministic, cùng thông điệp | **Không** | Riêng nhiễu hệ thống |

## 6. Bộ nhớ

| Đại lượng | Cách đo | Không bao gồm |
|---|---|---|
| Stack đỉnh | Chạy phép đo trên stack đã tô mẫu, tìm byte bị ghi đè sâu nhất, trừ phần nền của luồng | – |
| Heap đỉnh | `CRYPTO_set_mem_functions`, đếm mọi lần OpenSSL xin bộ nhớ | Phần phụ trội của bộ cấp phát |
| RSS đỉnh của client, server | `getrusage` | Là cả tiến trình, gồm mã chương trình |

Không dùng `tracemalloc`, vì nó chỉ thấy bộ nhớ do Python cấp phát.

## 7. Thống kê

- Trung vị là đại lượng chính, vì phân phối lệch phải.
- P95 và P99 dùng nearest-rank: mỗi giá trị là một độ trễ đã thực sự xảy ra.
- Với 10.000 mẫu, P99 dựa trên 100 mẫu lớn nhất. Với 5.000 handshake là 50 mẫu. Giá trị lớn nhất chỉ là lớn nhất **đã thấy**, không phải worst-case.
- Khi so hai cấu hình TLS, đơn vị độc lập là batch. Khoảng tin cậy 95 % tính trên chênh lệch trung vị ghép cặp theo 5 batch. Nếu coi 5.000 handshake là độc lập, khoảng tin cậy sẽ hẹp giả tạo.

## 8. Độ lặp lại

Toàn bộ thí nghiệm được chạy hai lần, cách nhau khoảng 11 phút. Số liệu chính thức là **lượt 2**. Bảng tổng hợp của lượt 1 nằm ở `results/replicate_run1/` để đối chiếu.

Lý do phải chạy lại: ở lượt 1, độ trễ echo 1 KiB lệch nhau 13–44 µs giữa các cấu hình, trong khi sau handshake mọi cấu hình dùng chung AES-256-GCM. Nguyên nhân là chương trình bấm giờ đúng lượt echo đầu tiên, lúc server còn đang xử lý `Finished`. Cách đo đã được sửa như trong bảng ở mục 4. Phần đo thuật toán và handshake giữ nguyên giữa hai lượt, nên so được với nhau.

## 9. Giới hạn của phương pháp

- **Localhost không có độ trễ mạng và mất gói.** Dung lượng lớn của ML-DSA gần như không bị phạt ở đây, trong khi trên mạng thật có thể cần thêm vòng đi về. Đây là giới hạn quan trọng nhất.
- Một máy, một CPU di động, bộ điều tốc `powersave`, turbo bật. Không chỉnh được vì cần quyền quản trị. Giá trị tuyệt đối chỉ đúng cho máy này.
- Chuỗi chứng chỉ ngắn, không có CA trung gian, OCSP hay SCT.
- Không đo nhiều kết nối đồng thời, năng lượng và kênh kề.
- Benchmark không chứng minh thuật toán an toàn.
