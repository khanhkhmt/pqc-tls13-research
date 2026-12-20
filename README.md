# Mật mã hậu lượng tử (ML-KEM, ML-DSA) trong TLS 1.3 và so sánh hiệu năng với RSA/ECC

Bài tập lớn môn An ninh mạng. Dự án đo ML-KEM (FIPS 203) và ML-DSA (FIPS 204) ở hai mức: từng phép mật mã, và handshake TLS 1.3 thật giữa hai tiến trình client–server.

**Đọc trước:** [tóm tắt kết quả](reports/FINAL_SUMMARY.md) · [báo cáo nghiên cứu](reports/RESEARCH_REPORT.md) · [bảng số liệu](results/SUMMARY_TABLES.md) · [notebook trình bày](notebooks/pqc_tls13_research.ipynb)

## Chạy lại từ đầu

Yêu cầu: Linux x86-64 (Ubuntu 24.04 đã thử), Python ≥ 3.12 kèm `venv`, `gcc`, `make`, `perl`, `git`, `curl`, khoảng 2 GB trống. Không cần `sudo`, không thay đổi OpenSSL của hệ thống.

```bash
git clone https://github.com/khanhkhmt/pqc-tls13-research.git
cd pqc-tls13-research
bash scripts/setup_env.sh                       # build OpenSSL 3.5.10 và liboqs 0.17.0 vào .deps/, khoảng 2 phút trên i7-1255U

PY=.deps/venv/bin/python
$PY scripts/run.py check                        # xem cấu hình máy và phiên bản
$PY scripts/run.py test                         # kiểm thử
$PY scripts/run.py demo TLS-07 --text "Xin chào"   # gửi/nhận dữ liệu qua TLS 1.3 hậu lượng tử
$PY scripts/run.py bench-algo                   # đo thuật toán
$PY scripts/run.py bench-tls                    # đo TLS 1.3
$PY scripts/run.py analyze                      # tạo lại bảng và biểu đồ từ results/raw
$PY scripts/run.py all                          # test + đo + analyze, khoảng 9 phút
```

Thêm `--pilot` vào `bench-algo` hoặc `bench-tls` để chạy thử dưới một phút vào thư mục tạm, không ghi đè kết quả.

Muốn kiểm tra báo cáo mà không đo lại, chỉ cần `analyze`: mọi bảng và biểu đồ được sinh từ dữ liệu thô trong `results/raw/`.

### Windows

| Việc | Cách làm |
|---|---|
| Notebook trình bày, thuật toán ở tầng Python, kiểm thử thuật toán | Chạy trực tiếp. `pip install -r requirements.txt` rồi mở `notebooks/pqc_tls13_research.ipynb`. Dự án tự dùng `oqs.dll` có sẵn |
| Đo TLS và đo bằng C | Dùng WSL2 (Ubuntu), làm theo hướng dẫn Linux ở trên |
| Notebook ban đầu của nhóm | `notebooks/legacy_windows/`, giữ nguyên |

Tốc độ đo trên Windows và Linux không so trực tiếp được với nhau: khác CPU, trình biên dịch và bộ sinh số ngẫu nhiên. Kích thước khoá và chữ ký thì giống nhau. Phần Windows chưa được chạy thử lại sau khi tổ chức lại dự án.

## Cấu trúc

```text
src/
  classical/            RSA, ECC qua cryptography
  pqc/                  ML-KEM, ML-DSA qua liboqs-python
  interfaces.py         giao diện chung, để test và đo hai họ bằng cùng một đoạn mã
  tls/                  sinh chứng chỉ X.509, điều khiển client–server
  benchmark/
    native/             chương trình đo bằng C (OpenSSL EVP, liboqs, libssl)
    runner.py           điều phối batch, xáo trộn thứ tự, ghi số liệu thô
    rejection.py        đếm vòng lặp ML-DSA bằng bản cài đặt độc lập
    environment.py      ghi cấu hình máy
  analysis/             thống kê, bảng, biểu đồ
scripts/                setup_env.sh, run.py
tests/                  đúng đắn, thử sai, đối chứng chéo, TLS
notebooks/              notebook trình bày; legacy_windows/ là bản gốc
docs/                   kiểm định, lý thuyết, tổng quan tài liệu, phương pháp
reports/                báo cáo nghiên cứu, thực nghiệm, kỹ thuật, tóm tắt
results/
  raw/                  số liệu từng lần đo (csv.gz)
  processed/            bảng đã tổng hợp
  charts/               biểu đồ PNG 300 DPI
  baseline/             kết quả gốc và lần chạy lại notebook gốc, chỉ để đối chiếu
```

So với cấu trúc đề xuất trong đề bài, phần đo được viết bằng C trong `src/benchmark/native/`. Lý do ở [docs/01](docs/01_REPOSITORY_AUDIT.md): công cụ `s_time` có sai số đồng hồ và hai thư viện Python khác nhau không cho phép so công bằng.

## Cấu hình TLS

| ID | Trao đổi khoá | Xác thực |
|---|---|---|
| TLS-01 | X25519 | RSA-3072 PSS |
| TLS-02 | X25519 | ECDSA P-256 |
| TLS-03 | ECDHE P-256 | ECDSA P-256 |
| TLS-04 | X25519MLKEM768 | RSA-3072 PSS |
| TLS-05 | X25519MLKEM768 | ECDSA P-256 |
| TLS-06 | ML-KEM-768 | ML-DSA-65 |
| TLS-07 | X25519MLKEM768 | ML-DSA-65 |
| TLS-08…12 | bổ sung | xem [docs/04](docs/04_RESEARCH_METHODOLOGY.md) |

## Nguồn kế thừa và giấy phép

Dự án phát triển tiếp từ [kn4123/pqc-tls13-research](https://github.com/kn4123/pqc-tls13-research) (commit `c2fc417`, giấy phép MIT). Lịch sử commit và tên tác giả ban đầu được giữ nguyên. Danh sách phần kế thừa, phần sửa và phần mới nằm ở [docs/01](docs/01_REPOSITORY_AUDIT.md).

Đây là mã phục vụ học tập và đo đạc, không dùng cho hệ thống thật. Khoá và chứng chỉ chỉ sinh trong `certs/` khi chạy và không được đưa lên Git. PDF bài báo cũng không có trong repository; xem [docs/REFERENCES.md](docs/REFERENCES.md).
