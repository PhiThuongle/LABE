# Thử nghiệm Levelled ABE (KP-ABE và CP-ABE)

Bản cài **sao y công thức** hai cấu trúc trong bài báo:
H. Q. Le, P. T. Le, S. T. Trinh, W. Susilo, V. C. Trinh,
*"Levelled attribute-based encryption for hierarchical access control"*,
Computer Standards & Interfaces 93 (2025) 103957.

```
LABE\
  chay_LABE.bat       file chạy (menu hoặc tham số)
  bin\ labe.exe
  src\ labe.cpp, sysinfo.h, CMakeLists.txt
  ket_qua\<ngày_giờ>\ mỗi lần chạy một thư mục
```

## Chạy
- **Nhấp đúp** `chay_LABE.bat` → chọn 1 → nhập số lần chạy → chọn 5 cấu hình mặc định hoặc **tự nhập số thuộc tính và cấp độ**.
- **Dòng lệnh:** `chay_LABE.bat <so_lan> [So-TT Cap] [So-TT Cap] ...`
  - `chay_LABE.bat 50` — 5 cấu hình mặc định.
  - `chay_LABE.bat 30 10 4` — 10 thuộc tính, cấp độ 4.
  - `chay_LABE.bat 30 6 5 12 6` — hai cấu hình: (6 TT, cấp 5) và (12 TT, cấp 6).
- Gọi trực tiếp: `bin\labe.exe <so_lan> <file.csv> [So-TT Cap] ...`

Trong đó **Cap** (cấp độ / level) là số cấp bậc của mỗi thuộc tính — chính là điểm mấu chốt của Levelled ABE.
Không nhập cặp nào thì chạy 5 cấu hình mặc định (2,2) (4,2) (6,3) (8,3) (10,4). Mỗi cấu hình chạy cả KP và CP.

## Nội dung
Cài đặt đầy đủ **Setup / Encrypt / KeyGen / Decrypt** của cả hai cấu trúc (pairing, RELIC BLS12-381):
- **Levelled-KP-ABE** (Mục 4.1): khóa gắn chính sách, bản mã gắn tập thuộc tính.
- **Levelled-CP-ABE** (Mục 5.1): bản mã gắn chính sách, khóa gắn tập thuộc tính.

Mỗi lần chạy kiểm chứng **Decrypt khôi phục đúng khóa** K = e(g, g̃)^s (cột **DUNG**), rồi đo thời gian.

**Trung thành với bài báo:** phần tử bản mã C₁ (KP) / Cⱼ (CP) và phần tử Z khi giải mã được dựng
**chỉ từ tham số công khai** — các lũy thừa g̃^{αⁱ}, g̃^{αⁱβ} và g̃^{β/α} — bằng phép nhân-lũy-thừa đa thức,
đúng như bài báo yêu cầu (không dùng master key khi mã hóa hay khi tạo Z). Điểm mấu chốt đã kiểm tra:
Z₂ chính là Z₁ tại α=0 nhân E, nên số mũ (1/α)((β+E)·Z₁ − Z₂) là một đa thức/phân thức hợp lệ tính được
từ param, và phép khử cho đúng e(g,g̃)^s.

## File xuất ra
Mỗi lần chạy ghi vào `ket_qua\<ngày_giờ>\`:
- **`labe_results.xlsx`** — file Excel, **toàn bộ tiếng Việt có dấu** (mở trực tiếp bằng Excel). Gồm khối cấu hình máy và bảng kết quả với tiêu đề: Hệ mã hóa, Số thuộc tính, Cấp độ, Khởi tạo (ms), Sinh khóa (ms), Mã hóa (ms), Giải mã (ms), Giải mã đúng, Số lần chạy.
- `labe_results.csv` — cùng số liệu ở dạng CSV, kèm đầy đủ cột cấu hình máy.
- `labe_results_report.txt` — báo cáo.
- `cau_hinh_may.txt`, `tham_so.txt`.

## Cột kết quả
| Cột | Ý nghĩa |
|---|---|
| He | Lược đồ: KP-ABE hoặc CP-ABE |
| So-TT | Số thuộc tính (lớp) trong hệ |
| Cap | Cấp bậc (level) mỗi thuộc tính |
| KhoiTao(ms) | Thời gian khởi tạo hệ (sinh các lũy thừa param) |
| SinhKhoa(ms) | Thời gian sinh khóa bí mật |
| MaHoa(ms) | Thời gian mã hóa (dựng C₀, C₁/Cⱼ từ param) |
| GiaiMa(ms) | Thời gian giải mã (dựng Z + 2 pairing + lũy thừa) |
| DUNG | Số lần khôi phục đúng khóa trên tổng số lần chạy |

Trong CSV còn có đầy đủ cột cấu hình máy (CPU, xung, nhân/luồng, RAM, HĐH, trình biên dịch, thư viện).
Mỗi cấu hình có 1 lần chạy khởi động không tính vào trung bình.

## Lưu ý
- Thời gian **tăng theo tổng cấp bậc** (bậc của đa thức accumulator ∏(α+Uᵢ)^{tᵢ}), đúng tinh thần
  bài báo: dùng đại diện lớp thuộc tính + cấp bậc làm số mũ, thay vì mỗi cấp một thuộc tính riêng.
- Đây là bản chạy thử/kiểm chứng tính đúng đắn và đo hiệu năng; chưa bọc thành thư viện hoàn chỉnh,
  và tham số (số thuộc tính, cấp bậc) giữ nhỏ cho demo. Có thể tăng trong `settings` ở `src\labe.cpp`.

## Tự build lại
MSYS2 UCRT64:
```
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake git
git clone https://github.com/relic-toolkit/relic.git
cmake -S relic -B relic/build -G "MSYS Makefiles" -DALLOC=DYNAMIC -DFP_PRIME=381 -DARITH=easy \
      -DCHECK=off -DTESTS=0 -DBENCH=0 -DWSIZE=64 -DSHLIB=OFF -DOPSYS=WINDOWS -DSEED=WCGR \
      -DCMAKE_INSTALL_PREFIX=%USERPROFILE%\relic-inst
cmake --build relic/build && cmake --install relic/build
cmake -S src -B build -G "MSYS Makefiles" -DRELIC_ROOT=%USERPROFILE%\relic-inst && cmake --build build
```
