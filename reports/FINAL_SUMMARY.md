# Tóm tắt kết quả

**Câu hỏi:** đưa ML-KEM và ML-DSA vào TLS 1.3 thì tốn bao nhiêu so với RSA và ECC?

**Trả lời:** đổi trao đổi khoá thì rẻ (thêm 0,12 ms), đổi chữ ký mới đắt (thêm 0,64 ms và 8,2 KiB). Nên bật hybrid key exchange trước, chuyển chữ ký sau.

| Full handshake, trung vị | Độ trễ (ms) | So với cổ điển | CPU server (ms) | Dung lượng (B) |
|---|---|---|---|---|
| Cổ điển: X25519 + ECDSA P-256 | 0,41 | 1× | 0,15 | 1.089 |
| Cổ điển: X25519 + RSA-3072 | 1,82 | 4,4× | 1,56 | 2.057 |
| **Hybrid: X25519MLKEM768 + ECDSA P-256** | **0,53** | **1,3×** | 0,21 | 3.353 |
| Hybrid: X25519MLKEM768 + ML-DSA-65 | 1,15 | 2,8× | 0,73 | 11.717 |
| Hậu lượng tử: ML-KEM-768 + ML-DSA-65 | 1,06 | 2,6× | 0,70 | 11.653 |

![So sánh](../results/charts/fig11_classical_hybrid_pqc.png)

## Năm điều rút ra

1. **ML-KEM-768 nhanh ngang X25519** (79 so với 93 µs mỗi lượt), đổi lại truyền gấp khoảng 36 lần dữ liệu.
2. **Chữ ký là nơi tốn kém.** ML-DSA-65 thêm 0,64 ms và 8,2 KiB so với ECDSA, nhưng vẫn nhanh hơn RSA-3072.
3. **Bản cài đặt quyết định nhiều.** Cùng ML-DSA-65, liboqs (AVX2) ký nhanh hơn OpenSSL 3.5 khoảng 6,8 lần.
4. **Thời gian ký dao động là do thiết kế.** P99 gấp 4,4 lần trung vị; số vòng lặp giải thích khoảng 99,9 % khác biệt giữa các thông điệp.
5. **Sau handshake không còn khác biệt.** Dữ liệu dùng AES-256-GCM ở mọi cấu hình.

**Giới hạn cần nhớ:** đo trên localhost của một laptop, không có độ trễ mạng. Trên mạng thật, dung lượng lớn của ML-DSA có thể tốn hơn nhiều. Benchmark không chứng minh thuật toán an toàn.

## Bảng nghiệm thu

| Hạng mục | Kết quả | Bằng chứng |
|---|---|---|
| Nghiên cứu | PASS | `docs/02_THEORETICAL_BACKGROUND.md`, `docs/03_LITERATURE_REVIEW.md`, `docs/REFERENCES.md`; hai bài báo đọc toàn văn |
| Triển khai | PASS | `src/`; ML-KEM, ML-DSA, hybrid, RSA, ECC |
| Tính đúng đắn | PASS | 112/112 kiểm thử, `results/logs/tests.xml`; đối chứng chéo ba bản cài đặt |
| TLS 1.3 thật | PASS | 60.000/60.000 full handshake, không fallback |
| Benchmark | PASS | `results/raw/`; 10.000 mẫu mỗi phép, 5.000 handshake mỗi cấu hình. Sinh khoá RSA chỉ 200 mẫu |
| Tái lập | PASS trên Ubuntu | Đo hai lượt, lệch điển hình 0,3 % ở full handshake. Clone mới từ GitHub, dựng lại thư viện từ đầu: 112/112 kiểm thử đạt, `analyze` cho bảng và hình giống hệt từng byte. Chưa thử trên máy thứ hai |
| Chạy trên Windows | **BLOCKED** | Không có máy Windows để thử. Mã Python có nhánh cho Windows, phần C cần WSL2 |
| Biểu đồ | PASS | 14 biểu đồ 300 DPI, `results/charts/` |
| Tài liệu | PASS | README, 4 tài liệu, 4 báo cáo, notebook |
| GitHub | PASS | https://github.com/khanhkhmt/pqc-tls13-research. Kiểm tra bằng `git ls-remote origin main` |
