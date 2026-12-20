# Báo cáo kỹ thuật

Dành cho người muốn đọc mã, sửa mã hoặc thêm thuật toán. Kết quả đo nằm ở `EXPERIMENT_REPORT.md`.

## 1. Tổng thể

```text
                       scripts/run.py
      check · test · demo · bench-algo · bench-tls · analyze · all
          │                    │                        │
          ▼                    ▼                        ▼
      tests/          src/benchmark/runner.py     src/analysis/
                      batch, xáo thứ tự, ghi raw   thống kê, bảng, hình
          ┌────────────────────┼─────────────────────┐       ▲
          ▼                    ▼                     ▼       │
  native/bench_primitives  native/tls_bench    python_layer  │
     OpenSSL EVP, liboqs      libssl           cryptography, │
                                               liboqs-python │
          └──────────── results/raw/*.csv.gz ────────────────┘
```

Phần đo viết bằng C, phần điều phối và phân tích viết bằng Python. Hai bên chỉ trao đổi qua CSV, nên có thể kiểm tra số liệu thô mà không cần chạy chương trình.

## 2. Môi trường cô lập

`scripts/setup_env.sh` dựng mọi thứ trong `.deps/`, thư mục này không đưa lên Git:

| Thành phần | Phiên bản | Cách ghim |
|---|---|---|
| OpenSSL | 3.5.10 (LTS) | Kiểm tra SHA-256 của tarball |
| liboqs | 0.17.0 | Kiểm tra commit hash |
| Gói Python | `requirements.txt` | Phiên bản chính xác |

OpenSSL của hệ thống (3.0.13) không bị thay. Chương trình C trỏ thẳng tới `.deps/openssl/lib` bằng rpath.

liboqs được build với `OQS_USE_OPENSSL=OFF`. Nếu để mặc định, liboqs liên kết với `libcrypto` 3.5, trong khi tiến trình Python đã nạp `libcrypto` 3.0 của hệ thống, và việc nạp thư viện thất bại.

## 3. Giao diện chung

`src/interfaces.py` định nghĩa hai giao diện để RSA, ECC và PQC đi qua cùng một đoạn mã kiểm thử và đo:

| Thiết lập khoá | Chữ ký |
|---|---|
| `client_init()` → trạng thái, dữ liệu gửi | `keygen()` → public key, private key |
| `server_respond(dữ liệu)` → bí mật, dữ liệu trả | `sign(private key, thông điệp)` |
| `client_finish(trạng thái, dữ liệu)` → bí mật | `verify(public key, thông điệp, chữ ký)` |

**Thêm thuật toán:** thêm một dòng vào `KEX` hoặc `SIG` trong `src/config.py`, một lớp bọc trong `src/classical` hoặc `src/pqc`, và một mục trong bảng thuật toán của `bench_primitives.c`. Kiểm thử, bảng và biểu đồ tự nhận.

**Thêm cấu hình TLS:** thêm một dòng `TlsConfig` trong `src/config.py`. Không cần sửa mã C.

## 4. `bench_primitives.c`

- Mỗi lần chạy đo một thuật toán của một thư viện, sinh khoá mới, warm-up rồi đo.
- Chỉ phép mật mã nằm giữa hai lần đọc đồng hồ. Cấp phát vùng đệm, so bí mật chung và xác minh chữ ký nằm ngoài.
- Kết quả giữ trong RAM và chỉ ghi ra sau khi đo xong, để việc ghi không xen vào phép đo.
- `--mode sizes | memory | signdist | rejection` phục vụ từng thí nghiệm riêng.
- Đo stack: chạy phép mật mã trong một luồng có stack đã tô mẫu, tìm byte bị ghi đè sâu nhất. Đo heap: `CRYPTO_set_mem_functions`.
- X25519MLKEM768 không có định dạng SubjectPublicKeyInfo hay PKCS#8, vì đây là nhóm trao đổi khoá của TLS chứ không phải loại khoá dùng trong chứng chỉ.

## 5. `tls_bench.c`

Tiến trình cha là client, tiến trình con là server, nối qua TCP 127.0.0.1.

| Chế độ | Việc |
|---|---|
| `full` | Full handshake. Server không phát ticket, cache phiên tắt |
| `resume` | Handshake đầu lấy ticket, các lần sau bắt buộc là PSK-DHE |
| `app` | Full handshake, echo 1 KiB nhiều lượt, tải 1 MiB |
| `inspect` | In loại và độ dài từng thông điệp, mã thuật toán trong CertificateVerify, heap đỉnh |
| `demo` | Gửi và nhận văn bản |

Sau mỗi handshake, hàm `verify_state` so phiên bản, nhóm khoá, cipher, kết quả xác minh chứng chỉ, trạng thái resumption và thuật toán CertificateVerify với giá trị mong đợi.

Giữa hai handshake, client chờ bằng vòng lặp bận thay vì ngủ. Nếu ngủ, CPU hạ xung và handshake kế tiếp phải trả giá cho việc tăng xung trở lại.

## 6. Chứng chỉ

`src/tls/certs.py` sinh cho mỗi loại chữ ký một CA gốc và một chứng chỉ server bằng `openssl` 3.5: X.509 v3, `basicConstraints`, `keyUsage`, `extendedKeyUsage=serverAuth`, `subjectAltName=DNS:localhost`. CA dùng cùng thuật toán với chứng chỉ server. Khoá riêng nằm trong `certs/`, bị `.gitignore` chặn, và được sinh mới trên mỗi máy.

Chứng chỉ RSA do CA ký bằng PKCS#1 v1.5 như phổ biến trên web. Chữ ký CertificateVerify vẫn là RSA-PSS, vì TLS 1.3 không cho dùng PKCS#1 v1.5 ở đó.

## 7. Kiểm thử

`python scripts/run.py test` chạy 112 phép kiểm thử:

| File | Số | Nội dung |
|---|---|---|
| `test_key_exchange.py` | 30 | Hai bên cùng bí mật; bí mật mới mỗi lần; sai khoá riêng; implicit rejection của ML-KEM; RSA-OAEP từ chối ciphertext hỏng; kích thước theo FIPS 203 |
| `test_signatures.py` | 51 | Chữ ký đúng; sửa thông điệp; sửa đầu, giữa, cuối chữ ký; sai public key; kích thước theo FIPS 204 |
| `test_interop.py` | 10 | OpenSSL, liboqs và `dilithium-py` khớp nhau: chữ ký deterministic trùng từng byte, Encaps bên này Decaps bên kia |
| `test_tls.py` | 21 | 12 cấu hình đàm phán đúng; lệch nhóm khoá hoặc chữ ký thì hỏng chứ không fallback; CA lạ và sai tên máy bị từ chối; resumption không gửi lại chứng chỉ; dữ liệu ứng dụng qua lại |

Kiểm thử không phải đánh giá bảo mật. Dự án không chạy toàn bộ bộ vector ACVP của NIST và không phân tích kênh kề.

## 8. Phân tích

`src/analysis/report.py` đọc `results/raw/`, ghi `results/processed/*.csv`, `results/SUMMARY_TABLES.md` và 14 biểu đồ. Không có con số nào nhập tay vào bảng hay biểu đồ.

## 9. Những lỗi đã gặp khi làm

| Lỗi | Nguyên nhân | Cách sửa |
|---|---|---|
| liboqs-python không nạp được thư viện | Trộn hai phiên bản `libcrypto` trong một tiến trình | Build liboqs với `OQS_USE_OPENSSL=OFF` |
| Handshake dao động bất thường khi chạy thử | `usleep` giữa hai lần làm CPU hạ xung | Chờ bằng vòng lặp bận |
| Echo 1 KiB chênh 13–44 µs tuỳ cấu hình | Đo đúng lượt đầu, lúc server còn xử lý `Finished` | Đo sau khi kết nối ổn định, ghi riêng lượt đầu, chạy lại toàn bộ |
| Tỉ lệ TLS-06/TLS-02 trong bảng và trong hình khác nhau | Một nơi lấy trung vị gộp, một nơi lấy trung vị của trung vị từng batch | Thống nhất dùng trung vị gộp |
| Phân loại TLS-08 là hybrid | Nhầm giữa khoá lai và chữ ký PQC | Tách thành cấu hình đối chứng |
