# Cơ sở lý thuyết

Số trong ngoặc vuông trỏ tới `docs/REFERENCES.md`.

## 1. Vì sao cần mật mã hậu lượng tử

### 1.1. RSA và ECC dựa vào đâu

| Họ | Bài toán khó | Dùng để |
|---|---|---|
| RSA | Phân tích số nguyên lớn N = p·q | Mã hoá (OAEP), chữ ký (PSS) |
| ECC | Logarit rời rạc trên đường cong elliptic: biết P và Q = k·P, tìm k | Trao đổi khoá (ECDH, X25519), chữ ký (ECDSA, Ed25519) |

Với máy tính thông thường, chưa có thuật toán thời gian đa thức cho hai bài toán này. Nhờ vậy khoá ngắn vẫn an toàn: RSA-3072 và P-256 cùng được xếp mức khoảng 128 bit [13].

### 1.2. Thuật toán Shor

Cả hai bài toán đều quy được về **tìm chu kỳ của một hàm**. Shor [18] chỉ ra rằng máy tính lượng tử tìm được chu kỳ trong thời gian đa thức nhờ phép biến đổi Fourier lượng tử. Hệ quả:

- Tăng độ dài khoá không cứu được RSA hay ECC. Độ khó chỉ tăng theo đa thức, kẻ tấn công cần máy lớn hơn một chút là theo kịp.
- X25519, P-256, Ed25519, RSA-PSS đều bị ảnh hưởng như nhau.
- Mật mã đối xứng (AES, SHA-2, SHA-3) **không** bị phá theo cách này. Thuật toán Grover chỉ cho tăng tốc bậc hai, nên dùng khoá 256 bit là đủ dự phòng.

Máy tính lượng tử hiện nay chưa đủ lớn và đủ ổn định để làm việc này [17, mục 8.4]. Rủi ro nằm ở yếu tố thời gian.

### 1.3. Harvest Now, Decrypt Later

Kẻ tấn công có thể ghi lại lưu lượng TLS hôm nay và giải mã khi có máy tính lượng tử. Từ đó suy ra hai mức độ khẩn cấp khác nhau, và đây là chìa khoá để hiểu mô hình hybrid:

| Thành phần TLS | Bị tấn công hồi tố không? | Mức gấp |
|---|---|---|
| **Trao đổi khoá** | Có. Bản ghi cũ bị giải mã được | Cần đổi sớm |
| **Chữ ký xác thực** | Không. Giả mạo chữ ký năm 2040 không làm sai một handshake đã kết thúc năm 2026 | Đổi trước khi máy lượng tử xuất hiện |

NIST IR 8547 (bản dự thảo [14]) nêu cùng lập luận, và đề xuất ngừng cho phép RSA và ECC sau năm 2035; riêng mức 112 bit bị khuyến cáo hạn chế sau năm 2030.

## 2. Nền tảng lưới

### 2.1. Learning With Errors

Cho ma trận ngẫu nhiên **A** và **b = A·s + e** (mod q), trong đó **s** là bí mật và **e** là sai số nhỏ. Bài toán LWE là tìm **s**, hoặc phân biệt **b** với vector ngẫu nhiên [19].

Nếu không có **e**, đây chỉ là hệ phương trình tuyến tính và giải được bằng khử Gauss. Chính sai số nhỏ làm bài toán trở nên khó, và hiện chưa có thuật toán lượng tử hiệu quả nào được biết cho nó.

### 2.2. Module-LWE

LWE thuần cần ma trận rất lớn. Module-LWE thay mỗi phần tử bằng một đa thức trong vành R_q = Z_q[X]/(X²⁵⁶ + 1). Một ma trận k × k đa thức thay cho ma trận 256k × 256k số, nên khoá chỉ còn khoảng 1 KB. Phép nhân đa thức tính nhanh bằng NTT (biến đổi Fourier trên trường hữu hạn). Độ khó của Module-LWE được quy về bài toán trên lưới có cấu trúc module [20].

Tăng mức an toàn chỉ cần tăng k, giữ nguyên vành. Vì vậy ML-KEM-512, 768, 1024 dùng chung mã nguồn với k = 2, 3, 4.

> An toàn của lưới là **giả thuyết**, dựa trên việc nhiều năm nghiên cứu chưa tìm ra cách phá, không phải điều đã được chứng minh tuyệt đối. SIKE từng vào vòng trong của NIST rồi bị phá bằng máy tính thường năm 2022 [17, mục 3.5]. Đây là lý do chính để dùng hybrid.

## 3. ML-KEM (FIPS 203)

ML-KEM là **cơ chế đóng gói khoá** (KEM), dùng để hai bên có chung 32 byte bí mật. Nó **không** mã hoá dữ liệu ứng dụng.

| Phép | Ai làm trong TLS | Đầu vào | Đầu ra |
|---|---|---|---|
| KeyGen | Client | – | encapsulation key `ek`, decapsulation key `dk` |
| Encaps | Server | `ek` | ciphertext `c`, bí mật `K` |
| Decaps | Client | `dk`, `c` | `K` |

| Tham số [1, bảng 2 và 3] | k | `ek` | `dk` | `c` | Mức NIST |
|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 800 | 1.632 | 768 | Category 1 |
| ML-KEM-768 | 3 | 1.184 | 2.400 | 1.088 | Category 3 |
| ML-KEM-1024 | 4 | 1.568 | 3.168 | 1.568 | Category 5 |

Ba điểm cần nhớ khi giải thích số liệu:

1. **Decaps phải mã hoá lại.** Sau khi giải mã, nó tính lại ciphertext và so với `c` để chống tấn công chọn bản mã. Vì vậy Decaps thường tốn hơn Encaps.
2. **Implicit rejection.** Nếu ciphertext bị sửa, Decaps không báo lỗi mà trả về một khoá giả ngẫu nhiên. Hai bên sẽ lệch khoá, nên client không giải mã được bản ghi mã hoá đầu tiên của server và handshake dừng. Kiểm thử `test_mlkem_implicit_rejection` xác nhận hành vi này.
3. **KEM khác Diffie-Hellman về tương tác.** Server phải có `ek` của client rồi mới tính được. Điều này vừa khớp với TLS 1.3, nơi client gửi key share trước.

## 4. ML-DSA (FIPS 204)

ML-DSA phục vụ **chữ ký số**, tức xác thực, không tạo khoá chung. Nó theo mẫu *Fiat–Shamir with Aborts* [23].

Quy trình ký rút gọn:

```text
lặp:
    y  ← vector ngẫu nhiên "che"
    w  ← A·y
    c  ← Hash(thông điệp, phần cao của w)
    z  ← y + c·s1
    nếu z hoặc phần dư quá lớn  → bỏ, lặp lại      ← rejection sampling
trả về (c, z, gợi ý h)
```

**Vì sao phải bỏ và lặp lại?** Phân phối của z = y + c·s1 bị lệch theo khoá bí mật s1. Nếu công bố mọi z, kẻ tấn công gom đủ chữ ký sẽ suy ra s1. Chỉ giữ z nằm trong vùng mà phân phối không còn phụ thuộc s1 thì chữ ký mới không làm lộ khoá.

Hệ quả với hiệu năng: số vòng lặp là ngẫu nhiên, xấp xỉ phân phối hình học, nên **thời gian ký biến thiên do thiết kế**, không phải do lỗi cài đặt.

| Tham số [2, bảng 1 và 2] | (k, ℓ) | Public key | Private key | Chữ ký | Số vòng kỳ vọng | Mức NIST |
|---|---|---|---|---|---|---|
| ML-DSA-44 | (4, 4) | 1.312 | 2.560 | 2.420 | 4,25 | Category 2 |
| ML-DSA-65 | (6, 5) | 1.952 | 4.032 | 3.309 | 5,1 | Category 3 |
| ML-DSA-87 | (8, 7) | 2.592 | 4.896 | 4.627 | 3,85 | Category 5 |

ML-DSA-65 cần nhiều vòng hơn ML-DSA-87 vì số vòng phụ thuộc β và γ₂, không chỉ kích thước ma trận.

FIPS 204 có hai chế độ: **hedged** (mặc định, trộn thêm số ngẫu nhiên mỗi lần ký) và **deterministic** (cùng khoá và thông điệp luôn cho cùng chữ ký, tức cùng số vòng). Nghiên cứu này dùng chế độ thứ hai làm đối chứng.

## 5. TLS 1.3

### 5.1. Full handshake

```text
Client                                              Server
ClientHello
  + supported_groups, key_share      ───────────▶
  + signature_algorithms
                                                    ServerHello
                                                      + key_share
                                                    {EncryptedExtensions}
                                                    {Certificate}
                                                    {CertificateVerify}
                                     ◀───────────   {Finished}
{Finished}                           ───────────▶
[dữ liệu ứng dụng]                   ◀──────────▶   [dữ liệu ứng dụng]
{ } mã hoá bằng khoá handshake       [ ] mã hoá bằng khoá ứng dụng
```

Một vòng đi về (1-RTT) là đủ. Mật mã khoá công khai chỉ xuất hiện ở hai chỗ, và hai chỗ này **độc lập** với nhau:

| Chỗ | Việc | Cổ điển | Hậu lượng tử |
|---|---|---|---|
| `key_share` | Tạo bí mật chung | X25519, P-256 | ML-KEM, hoặc hybrid |
| `Certificate`, `CertificateVerify` | Chứng minh server là ai | RSA-PSS, ECDSA, Ed25519 | ML-DSA |

### 5.2. Từ bí mật chung đến dữ liệu

Bí mật chung đi qua HKDF để sinh các **session key**. Từ đó dữ liệu được bảo vệ bằng **mật mã đối xứng AEAD** (ở đây là AES-256-GCM). ML-KEM và ML-DSA không tham gia giai đoạn này, nên thay chúng không ảnh hưởng tốc độ truyền dữ liệu.

### 5.3. RSA trong TLS 1.3

Hay bị nhầm, nên ghi rõ:

- Trao đổi khoá bằng RSA (client mã hoá bí mật bằng public key của server) **đã bị loại bỏ** khỏi TLS 1.3 vì không có forward secrecy [3]. Trong nghiên cứu này, RSA-OAEP chỉ nằm ở benchmark độc lập.
- RSA **vẫn dùng để xác thực**, qua chữ ký RSA-PSS trong CertificateVerify.

### 5.4. Forward secrecy

Nếu khoá riêng của chứng chỉ bị lộ sau này, các phiên cũ vẫn an toàn vì khoá trao đổi là khoá tạm, dùng xong bỏ. Điều này đúng với ECDHE và đúng với ML-KEM khi mỗi handshake sinh cặp khoá mới.

### 5.5. Chữ ký trong chứng chỉ X.509

Với chuỗi CA gốc → server, client xác minh **hai** chữ ký: chữ ký của CA trên chứng chỉ và chữ ký CertificateVerify. Với ML-DSA-65, server gửi ít nhất 1.952 + 3.309 + 3.309 = 8.570 byte chỉ cho public key và hai chữ ký. Định dạng của ML-DSA trong X.509 do RFC 9881 [8] quy định.

### 5.6. Session resumption

Lần kết nối sau có thể dùng PSK từ session ticket, bỏ qua Certificate và CertificateVerify. Nghiên cứu này dùng chế độ PSK kèm trao đổi khoá mới (`psk_dhe_ke`) để giữ forward secrecy, và báo cáo riêng, không trộn với full handshake.

## 6. Hybrid key exchange

RFC 9954 [4] quy định cách ghép: chạy cả hai thuật toán, nối bí mật lại rồi đưa vào HKDF. Phiên vẫn an toàn **chừng nào còn ít nhất một** thành phần chưa bị phá. X25519MLKEM768 [5] là nhóm cụ thể được dùng ở đây:

| | ML-KEM-768 | X25519 | Tổng |
|---|---|---|---|
| Client gửi | 1.184 | 32 | 1.216 byte |
| Server gửi | 1.088 | 32 | 1.120 byte |
| Bí mật chung | 32 | 32 | 64 byte |

Hybrid bảo vệ trước hai rủi ro trái chiều: máy tính lượng tử phá X25519, hoặc có người tìm ra điểm yếu của ML-KEM.

Trạng thái chuẩn hoá tại ngày 20/12/2026:

| Cơ chế | Trạng thái |
|---|---|
| X25519MLKEM768 trong TLS 1.3 | RFC 10024, Standards Track |
| ML-KEM thuần trong TLS 1.3 | Bản nháp [6] |
| ML-DSA trong TLS 1.3 | Bản nháp [7] |
| ML-DSA trong chứng chỉ X.509 | RFC 9881 |

## 7. Phân biệt nhanh

| Câu hỏi | Trả lời |
|---|---|
| ML-KEM có mã hoá dữ liệu web không? | Không. Nó chỉ tạo khoá chung, AES-GCM mới mã hoá dữ liệu |
| ML-DSA có tạo khoá chung không? | Không. Nó chỉ ký |
| Dùng X25519MLKEM768 với chứng chỉ ECDSA đã an toàn lượng tử chưa? | Dữ liệu ghi lại hôm nay thì có. Việc xác thực thì chưa: kẻ có máy lượng tử trong tương lai có thể mạo danh server khi đó |
| ML-DSA-65 "mạnh bằng" RSA-3072? | Không có cơ sở. RSA-3072 ở mức ~128 bit trước máy cổ điển và bị Shor phá; ML-DSA-65 được NIST xếp Category 3 |
