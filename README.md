# Nghiên cứu Mật mã Hậu lượng tử (ML-KEM, ML-DSA) cho Giao thức TLS 1.3 và Đánh giá Hiệu năng so với RSA/ECC

Dự án thực nghiệm và benchmark hiệu năng trên **Windows thuần (Windows-native)** cho đề tài Bài tập lớn học phần **An ninh mạng**:
- So sánh thuật toán **Trao đổi khóa (KEM/KEX)**: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (chuẩn NIST FIPS 203 qua `liboqs`) với `X25519`, `ECDH-P256`, `ECDH-P384`, `RSA-2048-OAEP`, `RSA-3072-OAEP`.
- So sánh thuật toán **Chữ ký số (Digital Signatures)**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (chuẩn NIST FIPS 204 qua `liboqs`) với `Ed25519`, `ECDSA-P256`, `ECDSA-P384`, `RSA-2048-PSS`, `RSA-3072-PSS`.
- Demo & đo trực tiếp **bắt tay TLS 1.3 thực tế (Client–Server)** bằng OpenSSL 3.5+ trên 3 chế độ: **Cổ điển (RSA/ECC)**, **Lai (Hybrid `X25519MLKEM768`)**, và **Thuần hậu lượng tử (`ML-KEM + ML-DSA`)**.

---

## 1. Cấu trúc thư mục dự án

```text
pqc-tls13-research/
├── README.md                     # Hướng dẫn cài đặt, chạy code và nhật ký xử lý lỗi
├── requirements.txt              # Danh sách thư viện Python cần cài
├── run_all.py                    # Chạy toàn bộ benchmark + vẽ biểu đồ bằng 1 lệnh
├── libs/
│   └── liboqs-9.dll              # Thư viện liboqs 0.16.0 (Windows x64 độc lập, không cần DLL ngoài)
├── src/
│   ├── oqs_wrapper.py            # Lớp ctypes gọi trực tiếp liboqs C API (không cần compiler)
│   ├── bench_primitives.py       # Module 1: Benchmark kích thước & tốc độ (ML-KEM/ML-DSA vs RSA/ECC)
│   ├── bench_tls13.py            # Module 2: Demo & Benchmark TLS 1.3 Handshake thật (OpenSSL 3.5+)
│   └── plot_results.py           # Module 3: Vẽ 6 biểu đồ (300 DPI) & xuất bảng Markdown
├── certs/                        # Chứng chỉ X.509v3 tự động sinh khi chạy bench_tls13.py
└── results/
    ├── kem_benchmark.csv         # Số liệu kích thước & tốc độ KEM/KEX
    ├── sig_benchmark.csv         # Số liệu kích thước & tốc độ Chữ ký số (kèm CV%)
    ├── sig_sign_distribution.csv # Dữ liệu phân bố độ trễ từng lần ký (phân tích rejection sampling)
    ├── tls13_benchmark.csv       # Số liệu dung lượng gói tin & tốc độ bắt tay TLS 1.3
    ├── SUMMARY_TABLES.md         # Bảng tổng hợp Markdown sẵn sàng đưa vào báo cáo
    └── charts/                   # 6 biểu đồ PNG độ phân giải cao (300 DPI)
```

---

## 2. Yêu cầu hệ thống (Windows 10/11 64-bit)

1. **Python 3.10 trở lên** (khuyên dùng Python 3.11–3.14 hoặc Anaconda/Miniconda).
2. **Thư viện Python:** `cryptography`, `matplotlib`, `pandas`, `numpy` (cài từ `requirements.txt`).
3. **`liboqs` (`libs/liboqs-9.dll`):** Đã đóng gói sẵn trong thư mục `libs/` của dự án — **không cần cài Visual Studio hay CMake**. *(Xem mục 3.3 nếu muốn tự tải/cài lại từ đầu).*
4. **OpenSSL >= 3.5.0** (chỉ bắt buộc cho Module 2 `bench_tls13.py` vì OpenSSL từ bản 3.5 trở lên mới tích hợp sẵn `ML-KEM` và `ML-DSA` trong TLS 1.3). *(Xem mục 3.2 nếu máy bạn chưa có sẵn).*

---

## 3. Hướng dẫn cài đặt từng bước trên Windows

### 3.1. Cài thư viện Python (bắt buộc)
Mở **PowerShell** hoặc **Command Prompt** tại thư mục dự án `pqc-tls13-research`:

```powershell
pip install -r requirements.txt
```

### 3.2. Kiểm tra & cài đặt OpenSSL 3.5+ (cho Module 2: TLS 1.3 Handshake)

**Bước 1 — Kiểm tra máy bạn đã có sẵn OpenSSL 3.5+ chưa:**
```powershell
openssl version
openssl list -kem-algorithms | findstr /i "ML-KEM"
```
- Nếu kết quả hiện `OpenSSL 3.5.x` (hoặc mới hơn) và liệt kê `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `X25519MLKEM768` → **Máy bạn đã sẵn sàng, bỏ qua bước cài OpenSSL!**
- Nếu báo lỗi `'openssl' is not recognized` hoặc phiên bản cũ hơn `3.5.0` (ví dụ `OpenSSL 3.0.x` / `3.3.x`), hãy cài theo **1 trong 3 cách** dưới đây:

#### Cách A (Khuyên dùng — Nhanh nhất qua `winget` / Shining Light OpenSSL):
1. Mở PowerShell và chạy:
   ```powershell
   winget install --id ShiningLight.OpenSSL.Light -e
   ```
   *(Hoặc tải trực tiếp bộ cài `Win64 OpenSSL v3.5.x Light` tại https://slproweb.com/products/Win32OpenSSL.html).*
2. Thêm đường dẫn `C:\Program Files\OpenSSL-Win64\bin` vào biến môi trường **Path** của Windows (hoặc đóng/mở lại PowerShell — script `bench_tls13.py` cũng tự động quét thư mục này).

#### Cách B (Nếu bạn đã cài Anaconda / Miniconda):
Mở **Anaconda Prompt** và cập nhật OpenSSL lên bản 3.5+:
```powershell
conda install -y "openssl>=3.5"
```

#### Cách C (Qua MSYS2 — cài chung luôn với `liboqs`):
Nếu bạn cài MSYS2 theo mục 3.3 bên dưới, chạy thêm 1 dòng trong MSYS2:
```bash
pacman -Sy --noconfirm mingw-w64-ucrt-x86_64-openssl
```
Script `bench_tls13.py` sẽ tự động tìm thấy `C:\msys64\ucrt64\bin\openssl.exe`.

---

### 3.3. (Tùy chọn) Tự cài đặt và lấy file `liboqs-9.dll` từ đầu trên Windows
> **Lưu ý:** Dự án đã có sẵn file `libs/liboqs-9.dll` (bản `liboqs 0.16.0` độc lập cho Windows x64). Bạn **chỉ cần làm mục này** nếu muốn tự tái lập từ đầu hoặc cập nhật phiên bản `liboqs` mới hơn.

1. Cài **MSYS2** (~100 MB, nhẹ hơn rất nhiều so với Visual Studio Build Tools ~6 GB):
   ```powershell
   winget install --id MSYS2.MSYS2 -e --accept-source-agreements --accept-package-agreements
   ```
2. Cài gói binary chính thức `mingw-w64-ucrt-x86_64-liboqs` qua `pacman`:
   ```powershell
   C:\msys64\usr\bin\bash.exe -lc "pacman -Sy --noconfirm mingw-w64-ucrt-x86_64-liboqs"
   ```
3. Copy file DLL sang thư mục `libs/` của dự án:
   ```powershell
   Copy-Item "C:\msys64\ucrt64\bin\liboqs-9.dll" ".\libs\liboqs-9.dll" -Force
   ```
*(File `liboqs-9.dll` biên dịch từ UCRT64 chỉ phụ thuộc các DLL hệ thống có sẵn của Windows như `KERNEL32.DLL`, `ucrtbase.dll`, nên có thể copy sang bất kỳ máy Windows x64 nào để chạy ngay).*

---

## 4. Hướng dẫn chạy chương trình & Demo

### Chạy toàn bộ (1 lệnh duy nhất)
```powershell
python run_all.py
```
Lệnh này sẽ tự động chạy lần lượt cả 3 module (mất khoảng 2 phút) và xuất toàn bộ bảng số liệu + 6 biểu đồ vào thư mục `results/`.

### Hoặc chạy riêng từng module
```powershell
# Module 1: Đo kích thước khóa/chữ ký và tốc độ thuật toán (mặc định 500 vòng lặp)
python src/bench_primitives.py --iterations 500 --rsa-keygen-iters 20

# Module 2: Chạy demo & đo bắt tay TLS 1.3 thực tế (mặc định 3 lượt x 2 giây/kịch bản)
python src/bench_tls13.py --trials 3 --seconds 2

# Module 3: Vẽ lại 6 biểu đồ 300 DPI và xuất results/SUMMARY_TABLES.md
python src/plot_results.py
```

---

## 5. Nhật ký các lỗi thực tế đã gặp khi cài đặt & Cách khắc phục (Troubleshooting)

Mục này ghi lại chính xác các lỗi nhóm đã gặp trong quá trình dựng môi trường trên Windows và cách xử lý triệt để:

### Lỗi 1: `conda-forge` không có gói `liboqs` cho Windows và `pip install liboqs-python` đòi Visual Studio C++ Build Tools
- **Hiện tượng:** Chạy `conda search -c conda-forge liboqs` không có bản `win-64`. Còn `pip install liboqs-python` chỉ cài lớp bọc Python (không có `oqs.dll`), khi chạy sẽ tự động gọi `git`, `cmake` và `MSVC` (~6 GB) để compile từ mã nguồn.
- **Cách khắc phục:** Cài gói binary chính thức `mingw-w64-ucrt-x86_64-liboqs` qua **MSYS2** (~100 MB), lấy file `liboqs-9.dll` (độc lập, không cần DLL ngoài) đặt vào `libs/` và viết lớp bọc `ctypes` trực tiếp trong `src/oqs_wrapper.py`.

### Lỗi 2: `pacman` báo `error: failed retrieving file ... from mirror.msys2.org : The requested URL returned error: 403`
- **Hiện tượng:** Khi chạy `pacman -Sy --noconfirm mingw-w64-ucrt-x86_64-liboqs` trong MSYS2, một số mirror chính có thể trả về lỗi HTTP 403.
- **Cách khắc phục:** **Không cần lo lắng** — `pacman` sẽ tự động chuyển sang mirror dự phòng tiếp theo và hoàn tất cài đặt bình thường (kiểm tra dòng `installing mingw-w64-ucrt-x86_64-liboqs...`). Nếu toàn bộ mirror lỗi do mạng, chỉ cần chạy lại câu lệnh.

### Lỗi 3: OpenSSL trên Windows báo `Can't open "C:\Program Files\Common Files\ssl\/openssl.cnf" for reading`
- **Hiện tượng:** Khi chạy `openssl req` để tạo chứng chỉ số tự ký trên Windows (đặc biệt với bản OpenSSL đi kèm Anaconda), OpenSSL tìm file cấu hình ở đường dẫn mặc định không tồn tại vì biến môi trường `OPENSSL_CONF` chưa được thiết lập.
- **Cách khắc phục:** Trong `src/bench_tls13.py`, hàm `ensure_minimal_openssl_cnf()` tự động tạo file cấu hình tối giản `certs/openssl_min.cnf` và truyền rõ cờ `-config certs/openssl_min.cnf` vào lệnh `openssl req`.

### Lỗi 4: OpenSSL 3.5 báo `Verify return code: 26 (unsuitable certificate purpose)` và `num=79:invalid CA certificate`
- **Hiện tượng:** Khi chạy `openssl s_client` xác thực chứng chỉ server tự ký, OpenSSL 3.5 từ chối vì chứng chỉ CA tự sinh thiếu trường X.509v3 `basicConstraints = critical, CA:TRUE`.
- **Cách khắc phục:** Bổ sung đầy đủ 2 khối extension `[v3_ca]` (`basicConstraints = critical, CA:TRUE`, `keyUsage = critical, digitalSignature, cRLSign, keyCertSign`) và `[v3_server]` (`basicConstraints = critical, CA:FALSE`, `extendedKeyUsage = serverAuth`, `subjectAltName = DNS:localhost, IP:127.0.0.1`) vào `certs/openssl_min.cnf`, truyền `-extensions v3_ca` khi tạo CA và `-extfile ... -extensions v3_server` khi ký chứng chỉ Server. Sau khi sửa, tất cả các kịch bản đều đạt `Verify return code: 0 (ok)`.

### Lỗi 5: `openssl s_server` báo timeout / không khởi động được khi truyền `-groups ML-KEM-512`
- **Hiện tượng:** Truyền `-groups ML-KEM-512` (có dấu gạch ngang) khiến `openssl s_server` thoát ngay vì tên nhóm TLS không hợp lệ.
- **Cách khắc phục:** Kiểm tra danh sách tên nhóm TLS chuẩn bằng lệnh `openssl list -tls-groups`. Trong OpenSSL 3.5, tên nhóm TLS 1.3 thuần ML-KEM **viết liền không gạch ngang**: `MLKEM512`, `MLKEM768`, `MLKEM1024`, và nhóm lai là `X25519MLKEM768`.

### Lỗi 6: Đo độ trễ TLS 1.3 bằng `openssl s_client -www` bị cộng thêm ~1000 ms thời gian chờ đóng socket
- **Hiện tượng:** Gọi lặp lại `openssl s_client` trên Windows vừa bị cộng chi phí khởi tạo tiến trình, vừa bị dính ~1 giây chờ đóng kết nối nên mọi kịch bản đều cho kết quả ~1040 ms, che lấp hoàn toàn sự khác biệt giữa các thuật toán.
- **Cách khắc phục:** Tách rõ 2 phép đo chuẩn xác trong `src/bench_tls13.py`:
  1. Dùng `CountingTCPProxy` + `openssl s_client` để đếm chính xác từng byte dữ liệu bắt tay (`Client -> Server` và `Server -> Client`).
  2. Dùng công cụ đo hiệu năng chuyên dụng **`openssl s_time -new -tls1_3`** kết hợp file cấu hình `OPENSSL_CONF` tạm thời (`Groups = ...`) để đo hàng nghìn phiên bắt tay thuần liên tục, cho ra độ trễ chính xác tới từng mili-giây (`2.48 ms` – `4.98 ms`).

---

## 6. Kết quả nổi bật ghi nhận từ thực nghiệm

Xem bảng số liệu đầy đủ tại [`results/SUMMARY_TABLES.md`](results/SUMMARY_TABLES.md) và 6 biểu đồ tại [`results/charts/`](results/charts/):

1. **Tốc độ tính toán (CPU):**
   - `ML-KEM-768` (`KeyGen ~142 µs`, `Encaps ~143 µs`, `Decaps ~59 µs`) chạy nhanh ngang `ECDH-P256`, nhanh hơn `ECDH-P384` trên 20 lần và tạo khóa nhanh hơn `RSA-3072` trên 1.500 lần.
   - `ML-DSA` có độ dao động thời gian ký rất lớn (**CV ~44–50%**, so với ~10–20% ở ECC/RSA) do cơ chế **rejection sampling** (lặp lại đến khi vector chữ ký thỏa điều kiện biên) — trùng khớp với phân tích của tài liệu tham khảo `[2603.19340]`.
2. **Kích thước & Băng thông TLS 1.3:**
   - Nhược điểm lớn nhất của PQC là kích thước khóa, chữ ký và chứng chỉ tăng mạnh: dung lượng bắt tay TLS 1.3 tăng từ **1.690 B** (`X25519 + ECDSA-P256`) lên **3.955 B** ở chế độ lai (`X25519MLKEM768 + ECDSA-P256`, tăng 2,34x) và **12.254 B** ở chế độ thuần PQC mức NIST 3 (`ML-KEM-768 + ML-DSA-65`, tăng 7,25x).
   - Tuy nhiên về tốc độ bắt tay tổng thể, **Hybrid `X25519MLKEM768 + ECDSA-P256` (`3.13 ms/hs`) nhanh tương đương `X25519 + RSA-2048` (`3.11 ms/hs`)**, còn **Pure PQC `ML-KEM-768 + ML-DSA-65` (`4.60 ms/hs`) thậm chí nhanh hơn `X25519 + RSA-3072` (`4.98 ms/hs`)**.
