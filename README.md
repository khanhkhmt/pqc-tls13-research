# Nghiên cứu Mật mã Hậu lượng tử (ML-KEM, ML-DSA) cho Giao thức TLS 1.3 và Đánh giá Hiệu năng so với RSA/ECC

Dự án thực nghiệm và benchmark hiệu năng trên **Windows thuần (Windows-native)**, được gói gọn trong **1 Jupyter Notebook duy nhất (`pqc_tls13_benchmark.ipynb`)** có chia rõ từng phần bằng Markdown và chú thích tiếng Việt dễ hiểu:
- **Trao đổi khóa (KEM/KEX):** So sánh `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (NIST FIPS 203 qua `liboqs-python`) với `X25519`, `ECDH-P256`, `ECDH-P384`, `RSA-2048-OAEP`, `RSA-3072-OAEP`.
- **Chữ ký số (Digital Signatures):** So sánh `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (NIST FIPS 204 qua `liboqs-python`) với `Ed25519`, `ECDSA-P256`, `ECDSA-P384`, `RSA-2048-PSS`, `RSA-3072-PSS` (kèm phân tích hệ số biến thiên `CV%` do *rejection sampling*).
- **Giao thức TLS 1.3 thực tế:** Chạy kết nối Client–Server TLS 1.3 thật bằng `OpenSSL 3.5+` trên 3 chế độ **Cổ điển (RSA/ECC)**, **Lai (Hybrid `X25519MLKEM768`)**, và **Thuần hậu lượng tử (`ML-KEM + ML-DSA`)**.

---

## 1. Cấu trúc thư mục dự án

```text
pqc-tls13-research/
├── pqc_tls13_benchmark.ipynb     # Toàn bộ code benchmark, demo TLS 1.3, vẽ biểu đồ & kết quả
├── README.md                     # Hướng dẫn cài đặt Windows, chạy notebook và nhật ký xử lý lỗi
├── requirements.txt              # Danh sách thư viện Python cần cài
├── libs/
│   └── oqs.dll                   # Thư viện C liboqs 0.16.0 (Windows x64 độc lập, nạp trực tiếp cho liboqs-python)
├── certs/                        # Chứng chỉ X.509v3 tự động sinh khi chạy Phần 4 (không cần commit lên Git)
└── results/
    ├── kem_benchmark.csv         # Số liệu kích thước & tốc độ KEM/KEX
    ├── sig_benchmark.csv         # Số liệu kích thước & tốc độ Chữ ký số (kèm CV%)
    ├── sig_sign_distribution.csv # Dữ liệu từng lần ký (phân tích rejection sampling của ML-DSA)
    ├── tls13_benchmark.csv       # Số liệu dung lượng byte & tốc độ bắt tay TLS 1.3
    ├── SUMMARY_TABLES.md         # Bảng tổng hợp Markdown sẵn sàng đưa vào báo cáo
    └── charts/                   # 6 biểu đồ PNG độ phân giải cao (300 DPI)
```

---

## 2. Yêu cầu hệ thống (Windows 10/11 64-bit)

1. **Python 3.10 trở lên** (khuyên dùng Python 3.11–3.14 hoặc Anaconda/Miniconda).
2. **Thư viện Python:** `liboqs-python`, `cryptography`, `matplotlib`, `pandas`, `numpy`, `tabulate`, `jupyter` (cài bằng `requirements.txt`).
3. **`libs/oqs.dll`:** Đã đóng gói sẵn trong thư mục `libs/` — **không cần cài Visual Studio Build Tools hay CMake**. *(Xem mục 3.3 nếu muốn tự tải lại từ đầu).*
4. **OpenSSL >= 3.5.0** (chỉ bắt buộc cho Phần 4: Demo TLS 1.3 vì OpenSSL từ 3.5 trở lên mới tích hợp sẵn `ML-KEM` và `ML-DSA`). *(Xem mục 3.2 nếu máy bạn chưa có sẵn).*

---

## 3. Hướng dẫn cài đặt từng bước trên Windows

### 3.1. Cài thư viện Python (bắt buộc)
Mở **PowerShell** hoặc **Command Prompt** tại thư mục dự án `pqc-tls13-research`:

```powershell
pip install -r requirements.txt
```

### 3.2. Kiểm tra & cài đặt OpenSSL 3.5+ (cho Phần 4: TLS 1.3 Handshake)

**Bước 1 — Kiểm tra máy bạn đã có sẵn OpenSSL 3.5+ chưa:**
```powershell
openssl version
openssl list -kem-algorithms | findstr /i "ML-KEM"
```
- Nếu kết quả hiện `OpenSSL 3.5.x` (hoặc mới hơn) và liệt kê `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `X25519MLKEM768` → **Máy bạn đã sẵn sàng, bỏ qua bước cài OpenSSL!**
- Nếu báo lỗi `'openssl' is not recognized` hoặc phiên bản cũ hơn `3.5.0`, hãy cài theo **1 trong 3 cách**:

#### Cách A (Khuyên dùng — Nhanh nhất qua `winget` / Shining Light OpenSSL):
```powershell
winget install --id ShiningLight.OpenSSL.Light -e
```
*(Hoặc tải trực tiếp `Win64 OpenSSL v3.5.x Light` tại https://slproweb.com/products/Win32OpenSSL.html)*. Notebook sẽ tự động tìm `C:\Program Files\OpenSSL-Win64\bin\openssl.exe`.

#### Cách B (Nếu dùng Anaconda / Miniconda):
Mở **Anaconda Prompt** và chạy:
```powershell
conda install -y "openssl>=3.5"
```

#### Cách C (Qua MSYS2 — cài chung luôn với `liboqs`):
```bash
pacman -Sy --noconfirm mingw-w64-ucrt-x86_64-openssl
```
Notebook sẽ tự động tìm `C:\msys64\ucrt64\bin\openssl.exe`.

---

### 3.3. (Tùy chọn) Tự cài đặt và lấy file `oqs.dll` từ đầu trên Windows
> **Lưu ý:** Dự án đã có sẵn `libs/oqs.dll` (bản `liboqs 0.16.0` độc lập cho Windows x64). Bạn **chỉ cần làm mục này** nếu muốn tự tải lại từ đầu.

1. Cài **MSYS2** (~100 MB, nhẹ hơn rất nhiều so với Visual Studio Build Tools ~6 GB):
   ```powershell
   winget install --id MSYS2.MSYS2 -e --accept-source-agreements --accept-package-agreements
   ```
2. Cài gói binary chính thức `mingw-w64-ucrt-x86_64-liboqs`:
   ```powershell
   C:\msys64\usr\bin\bash.exe -lc "pacman -Sy --noconfirm mingw-w64-ucrt-x86_64-liboqs"
   ```
3. Copy file DLL vào thư mục `libs/` và **đổi tên thành `oqs.dll`** để `liboqs-python` nhận diện tự động:
   ```powershell
   Copy-Item "C:\msys64\ucrt64\bin\liboqs-9.dll" ".\libs\oqs.dll" -Force
   ```

---

## 4. Hướng dẫn mở và chạy Notebook

- **Cách 1 (Trong VS Code — khuyên dùng):** Mở file `pqc_tls13_benchmark.ipynb` → chọn Python Kernel → bấm **Run All** (chạy mất ~2 phút).
- **Cách 2 (Trình duyệt Jupyter Notebook):**
  ```powershell
  jupyter notebook pqc_tls13_benchmark.ipynb
  ```
- **Cách 3 (Chạy không cần mở giao diện, tự cập nhật kết quả vào file):**
  ```powershell
  jupyter nbconvert --to notebook --execute --inplace pqc_tls13_benchmark.ipynb
  ```

---

## 5. Nhật ký các lỗi thực tế đã gặp khi cài đặt & Cách khắc phục (Troubleshooting)

### Lỗi 1: `conda-forge` không có `liboqs` cho Windows & `pip install liboqs-python` đòi Visual Studio C++ Build Tools
- **Hiện tượng:** `conda search -c conda-forge liboqs` không có bản `win-64`. Còn `liboqs-python` trên PyPI chỉ chứa lớp Python wrapper (không kèm DLL), nếu không tìm thấy `oqs.dll` trên máy thì sẽ tự gọi `git`, `cmake` và `MSVC` (~6 GB) để compile từ mã nguồn.
- **Cách khắc phục:** Cài gói binary chính thức `mingw-w64-ucrt-x86_64-liboqs` qua **MSYS2** (~100 MB) để lấy file DLL độc lập, đặt vào `libs/oqs.dll` và thêm `libs/` vào `PATH` / `os.add_dll_directory()` trước khi `import oqs`.

### Lỗi 2: File DLL từ MSYS2 tên là `liboqs-9.dll` nên `liboqs-python` không tự tìm thấy
- **Hiện tượng:** MSYS2 xuất ra file `liboqs-9.dll` (cho `liboqs 0.16.0`), trong khi `liboqs-python` tìm tên `oqs.dll` trên Windows.
- **Cách khắc phục:** Đổi tên/copy `liboqs-9.dll` thành `libs/oqs.dll` (cùng phiên bản `0.16.0` khớp với `liboqs-python 0.16.0.2`).

### Lỗi 3: `pacman` báo `error: failed retrieving file ... from mirror.msys2.org : The requested URL returned error: 403`
- **Hiện tượng:** Mirror chính của MSYS2 đôi khi trả về lỗi HTTP 403 trong quá trình tải gói.
- **Cách khắc phục:** Không cần lo lắng — `pacman` tự động chuyển sang mirror dự phòng và cài bình thường (nếu toàn bộ mirror lỗi mạng, chỉ cần chạy lại lệnh).

### Lỗi 4: OpenSSL trên Windows báo `Can't open "C:\Program Files\Common Files\ssl\/openssl.cnf" for reading`
- **Hiện tượng:** Lệnh `openssl req` tạo chứng chỉ thất bại vì biến môi trường `OPENSSL_CONF` trên Windows chưa được thiết lập.
- **Cách khắc phục:** Phần 4 trong notebook tự động sinh file `certs/openssl_min.cnf` và truyền `-config certs/openssl_min.cnf`.

### Lỗi 5: OpenSSL 3.5 báo `Verify return code: 26 (unsuitable certificate purpose)` và `num=79:invalid CA certificate`
- **Hiện tượng:** OpenSSL 3.5 kiểm tra chặt X.509v3 nên từ chối chứng chỉ CA tự ký thiếu trường `basicConstraints = critical, CA:TRUE`.
- **Cách khắc phục:** Bổ sung đầy đủ 2 khối extension `[v3_ca]` và `[v3_server]` (`extendedKeyUsage = serverAuth`, `subjectAltName = DNS:localhost, IP:127.0.0.1`) vào `certs/openssl_min.cnf`. Sau khi sửa, tất cả 7 kịch bản TLS 1.3 đều đạt `Verify return code: 0 (ok)`.

### Lỗi 6: `openssl s_server -groups ML-KEM-512` bị lỗi / không khởi động được
- **Hiện tượng:** Truyền tên nhóm có dấu gạch ngang (`ML-KEM-512`) khiến OpenSSL 3.5 không nhận diện.
- **Cách khắc phục:** Kiểm tra bằng `openssl list -tls-groups` — trong OpenSSL 3.5, tên nhóm TLS 1.3 thuần ML-KEM **viết liền không gạch ngang**: `MLKEM512`, `MLKEM768`, `MLKEM1024`, và nhóm lai là `X25519MLKEM768`.

### Lỗi 7: Đo độ trễ bằng `openssl s_client -www` bị cộng thêm ~1000 ms chờ đóng kết nối
- **Hiện tượng:** Gọi lặp `openssl s_client` trên Windows bị dính ~1 giây thời gian chờ đóng socket nên mọi kịch bản đều ~1040 ms.
- **Cách khắc phục:** Tách rõ 2 phép đo: dùng `openssl s_client` để lấy chính xác dòng `SSL handshake has read X bytes and written Y bytes`, và dùng công cụ đo chuyên dụng **`openssl s_time -new -tls1_3`** kết hợp `OPENSSL_CONF` (`Groups = ...`) để đo tốc độ bắt tay thuần chính xác tới từng mili-giây.
