# Outline trình bày — Cách A (CVE-2023-50246 làm xương sống)

*Tài liệu lập kế hoạch cho nhóm. Chốt ngày 2026-12-13. Mỗi mục ghi người phụ trách và file bằng
chứng trong `results/`. Report + slides viết bằng tiếng Anh; file này (kế hoạch nội bộ) bằng tiếng Việt.*

## Nguyên tắc
Bài toán gốc của thầy: **so sánh ≥3 công cụ static/dynamic, ưu/nhược, hiệu quả.** Thay vì liệt kê
bảng số của 10 công cụ (chiều rộng), ta lấy **một lỗi thật, trực quan — CVE-2023-50246** làm trục kể
chuyện, rồi cho mỗi kỹ thuật trả lời cùng một câu hỏi: *"nó phát hiện / bỏ sót lỗi này thế nào, và tại
sao?"*. Ưu/nhược từng công cụ lộ ra qua một ví dụ cụ thể.

Để chứng minh nhận xét **không chỉ đúng với một lỗi**, giữ hai phần "xương sườn": thí nghiệm fuzzing
có đối chứng (`fair_compare`) và ma trận bug injection.

## Công cụ trình bày sâu (các công cụ khác → phụ lục)
| Kỹ thuật | Công cụ sâu | Phụ lục |
|---|---|---|
| Static | Clang Static Analyzer, Flawfinder | cppcheck, Semgrep |
| Verification | ESBMC | — |
| Fuzzing | AFL++ (grey-box), Radamsa (black-box) | libFuzzer, zzuf, CMPLOG |
| Runtime | AddressSanitizer, Valgrind | — |

## Phân công
- **A — Static:** Clang SA (cơ chế + kết quả trên 50246) + Flawfinder đối chứng.
- **B — Fuzzing:** AFL++ vs Radamsa vs zzuf; seed; phân tích *vì sao* (funnel, one-byte-away, showmap).
- **C — CVE deep dive:** root cause 50246, ASan, Valgrind, bản vá.
- **D — ESBMC + so sánh tổng:** verification, generalization (fair_compare + injection), bảng kết luận.

## Cây mục lục (report ↔ slide dùng chung)
| # | Mục | Người | File bằng chứng chính |
|---|---|---|---|
| 0 | Giới thiệu jq + tuyên bố phương pháp | chung | — |
| 1 | Con lỗi: CVE-2023-50246 (root cause, trigger, 3 điều kiện, bản vá) | C | `results/walkthrough/README.md`, commit `71c2ab5` |
| 2 | Static: Clang SA + Flawfinder | A | `results/cve/static_sites.csv`, `results/static/jq-1.7/`, `results/summary/static.csv` |
| 3 | Verification: ESBMC trên mã thật | D | `results/esbmc/cve-2023-50246/summary.csv`, `harness/esbmc/dectostring_50246.c` |
| 4 | Fuzzing: AFL++ vs Radamsa | B | `results/fuzz_fair/summary.csv`, `results/walkthrough/{funnel,afl_one_byte_away,showmap}.csv` |
| 5 | Runtime: ASan + Valgrind | C | `results/cve/logs/CVE-2023-50246-jq-1.7.log`, `results/fuzz/valgrind_50246/` |
| 6 | Tổng quát hóa: fair_compare + bug injection | D | `results/fuzz_fair/summary.csv`, `results/injection/static_scored.csv` |
| 7 | So sánh & kết luận (bảng trung tâm) | D | `results/walkthrough/tool_matrix.csv` |
| 8 | Phụ lục | chung | `results/cve/matrix.csv`, `results/cve/nan_threshold.csv`, `results/summary/` |

## Thông điệp cần chốt ở mỗi phần
- **Static:** mù với logic kích thước (`digits+14`); path-sensitive (Clang SA) báo gần đúng nhưng
  trượt dòng; lexical (Flawfinder) bỏ sót hẳn.
- **ESBMC:** triệt để — xét MỌI input trong miền, tự sinh counterexample; cái giá là phải mô hình hóa
  hàm gọi + giới hạn unwind; chỉ khả thi trên một hàm, không phải cả chương trình.
- **Fuzzing:** black-box nhận-biết-số (Radamsa) **thắng** grey-box (AFL++) ở đúng lỗi này; không phải
  vì grey-box kém mà vì lỗi cần một cấu trúc số hiếm; AFL chỉ cách 1 byte.
- **Runtime:** ASan/Valgrind xác nhận + định vị, không tự tìm ra input.
- **Kết luận:** không công cụ nào đủ một mình; phối hợp theo lớp lỗi.

## Sản phẩm
- `report/report_focused.md` — báo cáo tập trung (tiếng Anh, nộp thầy).
- `report/slides_focused.md` — slide (tiếng Anh).
- `report/report.md` cũ giữ làm **phụ lục kỹ thuật đầy đủ** (10 công cụ, mọi phiên bản).

## Ghi chú dữ liệu (đã rà 2026-12-13)
- `results/injection/matrix.csv` chấm theo **file** (lỏng) → **đã bị thay** bởi
  `results/injection/static_scored.csv` chấm theo **dòng** (±4 dòng quanh lỗi tiêm). Report dùng bản
  theo dòng + cột ASan (xác nhận cả 4 lỗi đều bị ASan bắt).
