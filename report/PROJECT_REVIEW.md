# Rà soát toàn bộ dự án — Static & Dynamic Security Analysis of `jq`

*Tài liệu để **bạn kiểm tra lại** công việc: pipeline chạy thế nào, đã làm được gì, gặp vấn đề gì
và xử lý ra sao, từ dữ liệu thô đi đến kết luận như thế nào. Mỗi con số đều kèm **file trong
`results/`** và **lệnh để tự chạy lại**. Cập nhật ngày 2026-12-12, sau đợt sửa theo peer review và
một lượt rà soát lại toàn bộ từ đầu đến cuối.*

> **Đọc nhanh — 6 điều quan trọng nhất**
> 1. Tái hiện được **cả 6 CVE** (trước đây ghi CVE-2023-50246 là "không có reproducer" — sai).
> 2. CVE-2023-50268 và CVE-2024-53427 **cùng một lỗi gốc**, chứng minh bằng phép đo (ngưỡng tràn 4→10 chữ số).
> 3. Hai kết luận lớn của bản nháp đầu **không đứng vững** khi chạy lại có đối chứng: "grey-box nhanh hơn
>    black-box ~290×" (thật ra ~1,5–1,8×) và "black-box không tăng coverage" (thật ra ngang grey-box trên target JSON).
> 4. **Radamsa (black-box) tìm lại được CVE-2023-50246 3/3 lần; AFL++ (grey-box) 0/6 lần.**
> 5. Các "hang" trên target JSON **không phải DoS** (chạy lại trên bản plain thì kết thúc <0,05 s);
>    chỉ các *filter* do kẻ tấn công cung cấp (`repeat(1)`, `recurse`) mới lặp vô hạn thật.
> 6. Còn tồn đọng: `report/report.html` đã lỗi thời; **chưa commit** (theo lựa chọn của bạn).

---

## Mục lục
1. [Yêu cầu đề bài ↔ sản phẩm](#1-yêu-cầu-đề-bài--sản-phẩm)
2. [Pipeline](#2-pipeline)
3. [Từng thí nghiệm: làm gì, kết quả, cách kết luận](#3-từng-thí-nghiệm-làm-gì-kết-quả-cách-kết-luận)
4. [Nhật ký xử lý vấn đề](#4-nhật-ký-xử-lý-vấn-đề)
5. [Những kết luận đã bị sửa (trước → sau)](#5-những-kết-luận-đã-bị-sửa-trước--sau)
6. [Phương pháp đi từ dữ liệu đến kết luận](#6-phương-pháp-đi-từ-dữ-liệu-đến-kết-luận)
7. [Hướng dẫn tự kiểm tra](#7-hướng-dẫn-tự-kiểm-tra)
8. [Hạn chế còn lại và việc chưa làm](#8-hạn-chế-còn-lại-và-việc-chưa-làm)
9. [Trạng thái file](#9-trạng-thái-file)

---

## 1. Yêu cầu đề bài ↔ sản phẩm

| Yêu cầu (`Projects-20261 (1).pdf`) | Đáp ứng thế nào | Bằng chứng |
|---|---|---|
| Chương trình C/C++ mã nguồn mở, nhận 1 file trên dòng lệnh, định dạng input phức tạp | `jq`: input JSON + ngôn ngữ filter (có lexer, parser, compiler, VM) | `report.md` §1, §3 |
| Thử ít nhất 3 công cụ static/dynamic | 10 công cụ: cppcheck, Clang SA, Flawfinder, Semgrep, ESBMC (static); AFL++, libFuzzer, Radamsa, zzuf, Valgrind + ASan/UBSan (dynamic) | `results/static/`, `results/fuzz*/`, `results/esbmc/` |
| So sánh ưu/nhược và hiệu quả | Bảng 6 + §10; thí nghiệm đối chứng 3 lần/cấu hình | `report.md` §6.2, §10 |
| *(Tùy chọn)* đối chiếu CVE đã biết | 6 CVE × 5 phiên bản | `results/cve/matrix.csv` |
| *(Tùy chọn)* thử bản cũ | jq 1.5, 1.6, 1.7, 1.7.1, 1.8.2 | mọi thư mục `results/` |
| *(Tùy chọn)* tiêm lỗi, xem công cụ nào bắt được | 4 lỗi CWE khác nhau trong jq 1.8.2 | `results/injection/` |
| *(Tùy chọn)* đổi cấu hình/seed | ASan bật/tắt, CMPLOG bật/tắt, có/không seed `bignum.json`, RNG seed cố định | `results/fuzz_fair/` |
| *(Tùy chọn)* điều tra (và sửa) lỗi | Phân tích lỗi gốc 50268/53427, 50246 | `results/cve/nan_threshold.csv` |
| Sản phẩm: báo cáo, mã nguồn, slide | `report/report.md`, `scripts/`, `harness/`, `docker/`, `report/slides.md` | — |

---

## 2. Pipeline

### 2.1 Môi trường

```
Windows 11 (host, 12 vCPU, ~6 GB RAM cho Docker)
 └─ Docker image "jq-sec"  ← docker/Dockerfile (base aflplusplus/aflplusplus)
     công cụ: AFL++ 5.04a · clang 20.1.2 · gcc 11.5 · cppcheck 2.13.0 · Flawfinder 2.0.20
              Semgrep 1.187.0 · Valgrind 3.22.0 · Radamsa 0.8a · zzuf 0.15 · ESBMC 8.8.0
     │
  container "jqsec"  ── bind mount ──  thư mục dự án  ↔  /work
     │   (mã nguồn jq được clone *bên trong image* tại /src/jq-git, tránh lỗi CRLF/đường dẫn Windows)
     │
  5 phiên bản × nhiều biến thể build  →  /build/<tag>-<variant>/jq     (scripts/build_jq.sh)
```

Lý do chọn kiến trúc này: toàn bộ công cụ Linux chạy giống hệt nhau trên mọi máy; script luôn
dùng line ending LF (`.gitattributes` ép `eol=lf`); mã nguồn jq không nằm trong repo.

### 2.2 Cùng một mã nguồn, nhiều cách biên dịch

| biến thể | trình biên dịch / cờ | dùng cho |
|---|---|---|
| `plain` | gcc -O2 -g | mốc so sánh, Valgrind, **phát lại hang** |
| `asan` | clang -O1 + ASan + UBSan | tái hiện CVE, triage |
| `afl` | afl-clang-fast + ASan + UBSan | AFL++ grey-box; **cũng là binary chung cho thí nghiệm đối chứng A/C** |
| `aflplain` | afl-clang-fast, không sanitizer | đo "thuế" sanitizer |
| `cmplog` | afl-clang-fast + CMPLOG | thử input-to-state (redqueen) |
| `cov` | gcc `--coverage` | đo line coverage thật bằng gcov-11 |
| `libfuzzer` | clang `-fsanitize=fuzzer,address,undefined` + 7 harness OSS-Fuzz của jq | fuzzing in-process |

Trong phiên này có build thêm `jq-1.7-afl` (cần cho thí nghiệm tìm lại CVE-2023-50246 trên 1.7).

### 2.3 Luồng dữ liệu (nguyên tắc: không gõ số bằng tay)

```
 scripts/*.sh, *.py  ──►  results/<thí nghiệm>/   (output thô: log, CSV, crash, trace)
                               │
                       scripts/collect.sh, script tổng hợp riêng
                               ▼
                     results/summary/*.csv, results/fuzz_fair/summary.csv, ...
                               ▼
                     report/report.md  (mỗi bảng ghi rõ file nguồn)
```

### 2.4 Thứ tự chạy

| # | Giai đoạn | Script | Output |
|---|---|---|---|
| 1 | Build 5 phiên bản × biến thể | `build_jq.sh`, `run_all.sh` | `/build/...` |
| 2 | Phân tích tĩnh | `static_analysis.sh` | `results/static/<ver>/` |
| 3 | Triage tĩnh + đối chiếu điểm CVE | `triage_sample.py`, `static_cve_sites.py` | `results/static/triage_sample.csv`, `results/cve/static_sites.csv` |
| 4 | Tái hiện CVE | `cve_repro.sh`, `nan_threshold.sh` | `results/cve/` |
| 5 | Fuzzing gốc (1 lần, 900 s) | `fuzz_plan.sh` → `run_afl/run_libfuzzer/run_blackbox.sh` | `results/fuzz/<campaign>/` |
| 6 | **Fuzzing đối chứng (3 lần/cấu hình)** | `fair_compare.sh A\|B\|C` | `results/fuzz_fair/` |
| 7 | Line coverage | `cov_fast.sh` | `results/fuzz/coverage.csv` |
| 8 | Phân loại hang | `hang_replay.py` | `results/fuzz/hang_replay.csv` |
| 9 | Tìm lại CVE bằng libFuzzer | `rediscover.sh` | `results/fuzz/lf_rediscover*.log` |
| 10 | Tiêm lỗi | `injection.sh`, `injection_score.py` | `results/injection/` |
| 11 | Model checking | `run_esbmc.sh` | `results/esbmc/` |
| 12 | Tổng hợp | `collect.sh` | `results/summary/` |

---

## 3. Từng thí nghiệm: làm gì, kết quả, cách kết luận

### 3.1 Phân tích tĩnh (4 công cụ × 5 phiên bản)

**Cách làm.** `static_analysis.sh <ver>` chạy cppcheck, scan-build (Clang SA), Flawfinder, Semgrep
lên `src/*.c` (loại trừ `lexer.c`/`parser.c` do máy sinh ra). Đếm bằng `collect.sh`.

**Kết quả** (`results/summary/static.csv`):

| phiên bản | LoC | cppcheck | Clang SA | Flawfinder | Semgrep |
|---|---:|---:|---:|---:|---:|
| 1.5 | 13 931 | 13 | 57 | 79 | 0 |
| 1.6 | 14 579 | 12 | 69 | 90 | 0 |
| 1.7 | 16 764 | 12 | 105 | 100 | 0 |
| 1.7.1 | 16 736 | 11 | 98 | 95 | 0 |
| 1.8.2 | 17 623 | 9 | 104 | 99 | 0 |

Thời gian trên 1.8.2 (`results/static/jq-1.8.2/timing.txt`): Flawfinder 1 s, Semgrep 3 s,
scan-build 176 s, cppcheck 185 s.

**Đếm cảnh báo ≠ tìm ra lỗi — nên phải triage:**
- **Flawfinder:** mẫu ngẫu nhiên 20/99 cảnh báo (RNG seed 2026, `triage_sample.py`), đọc mã nguồn
  từng chỗ → **20/20 false positive** (`results/static/triage_sample.csv`, mỗi dòng có lý do).
- **Clang SA:** 75/104 cảnh báo trên 1.8.2 là checker `security.insecureAPI` (bắt theo **tên hàm**,
  giống Flawfinder); 29 cảnh báo còn lại là path-sensitive (13 out-of-bound, 7 uninitialized
  argument, …), 15 trong số đó nằm trong thư viện vendored `decNumber`.
- **cppcheck** (1.8.2): `allocaCalled` ×4, `syntaxError` ×2 (cppcheck không parse được macro), 3 loại
  khác ×1 — cảnh báo chất lượng mã, không có lỗi an toàn bộ nhớ.
- **Semgrep = 0** trên mọi phiên bản: lỗi parse 1/1/4/4/5 file (1.5→1.8.2), ruleset C cộng đồng quá yếu
  (`results/static/*/semgrep.json`, trường `errors`).

**Công cụ tĩnh có chạm điểm CVE nào không?** `static_cve_sites.py` dùng **cùng tiêu chí với phần tiêm
lỗi**: một cảnh báo được tính nếu nằm trong **±4 dòng** quanh điểm CVE (dòng bị sửa trong commit vá,
hoặc frame nơi ASan báo lỗi), **cùng file**, **trên phiên bản ASan xác nhận là có lỗi**. Kết quả
(`results/cve/static_sites.csv`): trong 16 điểm, chỉ có 1 trúng — Flawfinder cảnh báo `char buf[]`
cạnh hàm đệ quy `jv_dump_term` (CVE-2016-4074). Đúng dòng nhưng **sai lý do**: nó cảnh báo mảng
trên stack theo tên, không phải phát hiện đệ quy không giới hạn.

**Kết luận:** công cụ tĩnh rẻ, không cần input, nhưng trên jq **không xác nhận được lỗi thật nào** và
**trượt mọi điểm CVE**, vì các lỗi này phụ thuộc giá trị lúc chạy (độ dài buffer, payload NaN, chỉ số `INT_MAX`).

### 3.2 Tái hiện CVE (6 CVE × 5 phiên bản, ASan+UBSan)

**Cách làm.** `cve_repro.sh` chạy input tái hiện của từng advisory trên bản `asan` của mỗi phiên bản;
ghi verdict, dòng báo lỗi đầu tiên và frame gây lỗi. Mới thêm: phân biệt **`code-not-present`**
(thư viện `decNumber` chỉ có từ 1.7) với **`clean`** (đã vá).

**Kết quả** (`results/cve/matrix.csv`; ● = tái hiện, · = đã vá, ∅ = chưa có mã lỗi):

| CVE | frame gây lỗi | 1.5 | 1.6 | 1.7 | 1.7.1 | 1.8.2 |
|---|---|:-:|:-:|:-:|:-:|:-:|
| CVE-2015-8863 | `check_literal` jv_parse.c:488 | ● | · | · | · | · |
| CVE-2016-4074 | `jv_dump_term` jv_print.c:140 (đệ quy) | ● | · | · | · | · |
| CVE-2023-50246 | `decToString` decNumber.c:3764 | ∅ | ∅ | ● | · | · |
| CVE-2023-50268 | `decNumberCopy` decNumber.c:3375 | ∅ | ∅ | ● | · | · |
| CVE-2024-53427 | `decNumberCopy` decNumber.c:3375 | ∅ | ∅ | ● | ● | · |
| CVE-2024-23337 | `jvp_array_write` jv.c (signed overflow) | ● | ● | ● | ● | · |

**CVE-2023-50246 (mới tái hiện được).** Input cũ chỉ là `echo '0'` — một placeholder không bao giờ
kích hoạt lỗi, vậy mà bản nháp lại kết luận "không có reproducer". Input đúng là `-10E-1000010001`:
khi in ra cần `digits+15` byte (tính cả NUL) nhưng jq 1.7 chỉ cấp `digits+14` → ghi tràn 1 byte trên
heap. Đối chiếu với diff 1.7→1.7.1: dòng `digits + 14` được sửa thành `digits + 15 /* 14 + NUL */`.

**50268 và 53427 là cùng một lỗi gốc — có bằng chứng đo được.** `nan_threshold.sh` thử `1 != NaN<k chữ số>`
với k = 0…16 trên 3 phiên bản (`results/cve/nan_threshold.csv`):

| phiên bản | tràn từ | đối tượng bị tràn | ý nghĩa |
|---|:-:|---|---|
| 1.7 | ≥ 4 chữ số | `res` (12 B), `jvp_number_cmp` jv.c:752 | cả hai CVE đều kích hoạt |
| 1.7.1 | ≥ 10 chữ số | `res` (= `decNumber` + 1 unit), jv.c:743 | bản vá chỉ **nới buffer thêm 1 unit** |
| 1.8.2 | — | — | NaN có payload bị **từ chối ngay lúc parse** (commit `a09a4df`) |

→ Bản vá 1.7.1 không bỏ phép copy không giới hạn, chỉ nâng ngưỡng từ 4 lên 10 chữ số; payload dài hơn
vẫn tràn — đó chính là CVE-2024-53427. Câu cũ "fix chưa triệt để" là suy luận; giờ đã có bằng chứng ở mức code.

### 3.3 Fuzzing gốc (1 lần/campaign, 900 s)

**Cách làm.** `fuzz_plan.sh 900`: 5 campaign AFL++ chạy song song, sau đó 3 libFuzzer + 2 black-box chạy song song.

**Kết quả** (`results/summary/fuzz.csv`, đã cập nhật lại trong phiên này):

| campaign | fuzzer | build | execs | exec/s |
|---|---|---|---:|---:|
| afl_json_171 / afl_json_latest | AFL++ | 1.7.1 / 1.8.2 +ASan, `jq . F` | 82 003 / 79 568 | 89 / 87 |
| afl_filter_latest | AFL++ | 1.8.2 +ASan, filter | 180 763 | 197 |
| afl_filter_cmplog | AFL++ | +CMPLOG | 172 891 | 189 |
| afl_filter_nosan | AFL++ | 1.8.2 không san, filter | 1 082 833 | 1 180 |
| lf_parse_latest | libFuzzer | `jq_fuzz_parse` | 3 898 380 | 4 308 |
| lf_execute_latest / _171 | libFuzzer | `jq_fuzz_execute` | 242 113 / 317 136 | 260 / 342 |
| bb_radamsa_171 / bb_zzuf_171 | black-box | 1.7.1 +ASan, `jq . F` | 3 653 / 3 918 | 4,0 / 4,3 |

**Line coverage thật** (`results/fuzz/coverage.csv`, gcov-11 trên `src/*.c`, **9 933 dòng**):
seed 45,8% → afl_filter_latest 60,1% → afl_filter_nosan 64,7%; afl_json_latest 36,7%.

**Bảng này chỉ mang tính tham khảo, không phải bảng xếp hạng công cụ:** các campaign khác nhau về
binary, target, phiên bản và timeout. Bản nháp đầu đã rút kết luận từ bảng này và sai (xem §5).

### 3.4 Fuzzing đối chứng (3 lần/cấu hình) — thí nghiệm mới

**Cách làm.** `fair_compare.sh` chỉ thay đổi **một biến** trong mỗi batch; RNG seed cố định
(`AFL -s r`, `RANDOM=r`); timeout 1 s cho tất cả; AFL không dùng dictionary ở batch A/C (vì
black-box không có). Kết quả: `results/fuzz_fair/summary.csv`.

**Batch A — grey-box vs black-box.** Giữ nguyên: binary `jq-1.7.1-afl` (ASan+UBSan), target `jq . F`,
seed, timeout 1 s; 9 tiến trình chạy cùng lúc nên chịu tải như nhau.

| | exec/s (trung bình 3 lần) | execs | line coverage (bản cov 1.7.1) | crash |
|---|---:|---:|---:|---:|
| AFL++ | 61 (46–92) | ~55 351 | **38,1%** | 0/3 |
| Radamsa | 34 | ~30 361 | 37,9% | 0/3 |
| zzuf | 40 | ~35 913 | 37,8% | 0/3 |
| *(chỉ seed)* | — | — | 36,8% | — |

→ Grey-box chỉ chạy được nhiều input hơn **~1,5–1,8×**, và cả ba đạt **cùng ~38%** coverage trên target
JSON (gần như không vượt mốc seed). Lợi thế thật của grey-box là trên target **filter** (45,8→64,7%).

**Batch B — "thuế" sanitizer.** jq 1.8.2, target filter, AFL có ASan vs không ASan, 2 tiến trình/lần.

| | exec/s từng lần | trung bình |
|---|---|---:|
| AFL++ +ASan | 82 / 77 / 89 | 83 |
| AFL++ không san | 1 845 / **394** / 1 958 | 1 399 |

→ Chậm **~17× trung bình** (22×, 5×, 22× từng lần). Con số 6× cũ được đo khi 5 tiến trình AFL tranh
băng thông bộ nhớ, làm bản nhanh bị kìm lại. Lần thứ 2 của bản no-san chậm bất thường (394 exec/s) —
đã ghi rõ trong báo cáo, không loại bỏ.

**Batch C — tìm lại CVE-2023-50246.** jq 1.7, `jq . F`, 1 800 s × 3 lần.

| fuzzer | số lần tìm thấy | crash đầu tiên |
|---|:-:|---|
| AFL++ (đủ seed) | **0/3** | — |
| AFL++ (bỏ seed `bignum.json`) | 0/3 | — |
| **Radamsa** | **3/3** (tổng 7 crash) | 106 s, 522 s, 834 s |
| zzuf | 0/3 | — |

Kiểm chứng: cả 7 crash đều là `heap-buffer-overflow WRITE` trong `decToString` (trace trong
`results/fuzz_fair/C_radamsa_r*/crashes/*.stderr`). Ví dụ input:
`[-38807132618692447880591162030710462727E-1000295883, ...` — tức là đột biến từ `…E-999999999`
trong `seeds/json/bignum.json`. **Cách giải thích:** Radamsa "hiểu" số nên đẩy số mũ vượt ngưỡng tràn mà
literal vẫn parse được; havoc theo byte của AFL hiếm khi tạo ra một số mũ khổng lồ mà vẫn hợp lệ;
zzuf chỉ lật bit nên không bao giờ làm được.

### 3.5 Hang có phải DoS không?

**Vấn đề.** Với fuzzer, "hang" chỉ có nghĩa là *vượt timeout*. Dưới ASan (chậm vài lần) và khi nhiều
tiến trình cùng chạy, nó có thể chỉ là *chậm*.

**Cách làm.** `hang_replay.py` chạy lại từng hang trên **bản `plain`** (không instrument), lần lượt từng
cái trên máy rảnh, trần 30 s, giới hạn bộ nhớ 3 GB; các timeout của libFuzzer được chạy lại trên chính harness.

**Kết quả** (`results/fuzz/hang_replay.csv`, 30 dòng): 19 "vẫn chạy sau 30 s", 11 "kết thúc".

| loại | kết quả trên bản plain | kết luận |
|---|---|---|
| filter `repeat(1)`, `limit(…; repeat(1))`, `[recurse(.)]`, `.[878888888…]=4`, `range(0; rất lớn)` | vẫn chạy sau 30 s | **không dừng thật** |
| tài liệu JSON `[NaN, nan, Infinity, …]` (AFL json) | kết thúc <0,05 s (lỗi parse) | artifact do ASan + tải CPU |
| timeout của libFuzzer | kết thúc <0,2 s | artifact do tải CPU |

→ Chỉ filter do kẻ tấn công cung cấp mới lặp vô hạn — điều đương nhiên với ngôn ngữ Turing-complete.
**Không có DoS chỉ dựa trên dữ liệu.** Bản nháp cũ từng mô tả hang JSON là "`[[[…` lồng sâu" — input
thật **không hề** như vậy; đã sửa.

### 3.6 Tìm lại CVE-2024-53427 bằng libFuzzer

- Input FDP viết tay (`results/fuzz/lf_harness_poc/poc_53427.fdp`) → `stack-buffer-overflow` trong
  `decNumberCopy` trên harness 1.7.1, sạch trên 1.8.2 (`run-1.7.1.log`, `run-1.8.2.log`) → harness
  *quan sát được* lỗi.
- Fuzzing từ seed gần đúng (NaN với payload 2 chữ số và không payload, `rediscover.sh`) + dictionary
  NaN, 2 lần × ~200 s → đạt 6 080 và 6 557 edge, **0 crash** (`results/fuzz/lf_rediscover*.log`).
- **Kết luận:** lỗi cần input có cấu trúc 3 trường (program · NaN payload dài · JSON hợp lệ) nên đột biến
  ngắn hạn không tổng hợp ra được — trái ngược với 50246, nơi chỉ một con số là đủ.

### 3.7 Tiêm lỗi (4 lỗi CWE vào jq 1.8.2)

**Cách làm.** `inject_bugs.py` vá 4 lỗi có thể chạm tới (strcpy tràn stack, revert kiểm tra biên →
off-by-one heap = CVE-2015-8863, sprintf vào buffer 8 byte, use-after-free). `injection.sh` chạy công cụ
tĩnh trên file đã vá + bản ASan với input kích hoạt. `injection_score.py` chấm **theo dòng (±4)**.

**Kết quả** (`results/injection/static_scored.csv`, `matrix.csv`):

| lỗi | ASan + trigger | Flawfinder | Clang SA | cppcheck |
|---|:-:|:-:|:-:|:-:|
| B1 strcpy (CWE-121) | ✓ | ◐ | ◐ | ✗ |
| B2 off-by-one heap (CWE-193) | ✓ | ✗ | ✗ | ✗ |
| B3 sprintf (CWE-787) | ✓ | ◐ | ◐ | ✗ |
| B4 use-after-free (CWE-416) | ✓ | ◐ | ◐ | ✗ |

✓ = phát hiện đúng loại lỗi; ◐ = cảnh báo đúng vị trí nhưng **sai lý do** (bắt theo tên hàm
`strcpy`/`sprintf`/`memcpy`); ✗ = trượt. Clang SA ở chế độ một file chỉ kích hoạt `insecureAPI`.

**Lưu ý khi kiểm tra:** `matrix.csv` (thô) có cột "YES" theo kiểu *có bất kỳ cảnh báo nào trong file*
— cách chấm này cho điểm ảo, đã được thay bằng `static_scored.csv` (±4 dòng). Báo cáo dùng bản chấm
theo dòng. Dòng được ghi trong báo cáo (153, 202, 272, 425) là câu lệnh lỗi; `static_scored.csv` ghi
dòng comment đánh dấu `INJECTED` (151, 200, 272, 425) — cửa sổ ±4 bao cả hai.

**Kết luận:** ASan bắt cả 4/4 *vì đã có input kích hoạt* (đây là đo khả năng phát hiện, không phải khả
năng fuzzer tìm ra lỗi). B2 không có lời gọi API nguy hiểm nào → mọi công cụ tĩnh đều trượt. n = 4,
lỗi tự chọn → chỉ mang tính minh họa, không phải thống kê.

### 3.8 Model checking với ESBMC

**Cách làm.** Trích 2 hàm thành mô hình nhỏ (`harness/esbmc/`), chạy bản lỗi và bản vá (`-DFIXED`), `--unwind 66`.

| mô hình | thuộc tính | bản lỗi | bản vá |
|---|---|---|---|
| `tokenadd` (CVE-2015-8863) | `assert(pos < len)` trước khi ghi NUL | **FAILED**, phản ví dụ `n = 64` | SUCCESSFUL |
| `jvp_array_write_len` (CVE-2024-23337) | `--overflow-check` trên `idx + 1` | **FAILED** (tràn phép cộng) | SUCCESSFUL |

Nguồn: `results/esbmc/{tokenadd,arraywrite}_{buggy,fixed}.log` (dòng `VERIFICATION …`).
**Giới hạn:** mô hình viết tay (ví dụ `tokenadd` mô hình hóa `len` nhân đôi từ 8, còn jq thật dùng
`len*2+256`); kết quả là "thuộc tính an toàn đúng trong miền có giới hạn", không phải "chứng minh bản vá đúng".
Chạy thẳng trên mã `realloc` của jq thì solver không dừng.

### 3.9 Valgrind Memcheck (mới dùng thật trong phiên này)

`results/fuzz/valgrind_50246/`: trên bản **plain** jq 1.7 (không biên dịch lại), cả PoC lẫn input
Radamsa tìm ra đều cho `Invalid write of size 1 … decToString` (2 lỗi). Bản plain chạy không có
Valgrind thì **im lặng, exit 0** (10 ms); bản 1.7.1 đã vá: 0 lỗi. → Valgrind phát hiện được mà không
cần rebuild, nhưng chậm (690–913 ms so với 10 ms, phần lớn là chi phí khởi động); ASan cần rebuild
nhưng đủ nhanh để chạy trong vòng lặp fuzzing.

---

## 4. Nhật ký xử lý vấn đề

### 4.1 Các phiên trước (theo ghi chép cũ; những chỗ có ✔ đã được kiểm lại trong phiên này)

| Vấn đề | Nguyên nhân gốc | Cách xử lý |
|---|---|---|
| Build Radamsa lỗi | DNS / tải Owl Lisp | cài qua apt, fallback build từ nguồn |
| jq-1.5 build lỗi | `--with-oniguruma=yes` bị hiểu là prefix; `builtin.inc` chưa được sinh khi build `-j` | bỏ cờ với 1.5; `make src/builtin.inc` trước |
| Bản ASan không được instrument | đặt CFLAGS nhưng không chạy lại `./configure` | configure lại dưới env ASan; kiểm tra bằng `nm` |
| ✔ Throughput libFuzzer bị thổi phồng | chế độ fork: `exec/s` trên log là tốc độ tức thời của job con cuối (12 123) | `collect.sh` tính tổng execs ÷ thời gian: 3 898 380 / 905 s = **4 308** |
| lcov lỗi | gcov hệ thống ≠ gcov của gcc-11 | dùng `gcov-11` |
| ✔ Chấm tĩnh cho "điểm ảo" | tính là bắt được nếu có cảnh báo *bất kỳ đâu* trong file | `injection_score.py`: chỉ tính ±4 dòng |
| ESBMC bùng nổ trạng thái | chạy thẳng trên mã realloc | trích thành mô hình nhỏ + assert bất biến |
| Peer review lần 1 | thiếu ESBMC trong Dockerfile, README chỉ build plain+asan | Dockerfile cài ESBMC 8.8, thêm `run_all.sh`, bảng tiêm lỗi 3 mức |

### 4.2 Phiên này (sửa theo peer review + rà soát lại)

| # | Vấn đề phát hiện | Nguyên nhân gốc | Cách xử lý | Bằng chứng |
|---|---|---|---|---|
| 1 | "CVE-2023-50246 không có reproducer" | input là placeholder `echo '0'` | dùng trigger thật `-10E-1000010001`; thêm verdict `code-not-present` | `results/cve/matrix.csv` |
| 2 | "53427 chứng tỏ fix 50268 chưa triệt để" chỉ là suy luận | chưa có phép đo | quét độ dài payload 0–16 trên 3 phiên bản | `results/cve/nan_threshold.csv` |
| 3 | So sánh grey/black-box lệch điều kiện ("~290×") | khác binary (ASan bật/tắt), target, timeout (2 s vs 3 s), mức tải | `fair_compare.sh` batch A: cùng binary/target/seed/timeout, 3 lần | `results/fuzz_fair/summary.csv` |
| 4 | Black-box chỉ ~4 exec/s | tranh CPU với 3 job libFuzzer, 41 timeout × 3 s ≈ 123 s bị mất, đọc seed qua bind mount chậm ~2× | viết lại `run_blackbox.sh` (seed local, timeout tùy chỉnh, kiểm tra ELF) | `results/fuzz/blackbox_overhead.txt` (chạy riêng: 46,6 exec/s) |
| 5 | Coverage của black-box "= 0" | script cũ **không lưu** input nên không có gì để phát lại | lưu toàn bộ queue; đo bằng `cov_fast.sh` | `coverage.csv` (dòng `A_*`) |
| 6 | `cov_fast.sh` đếm gấp đôi số dòng (19 866) | cộng cả dòng tổng cuối của gcov vào tổng từng file | chỉ đọc dòng tổng của gcov (9 933); dùng `GCOV_PREFIX` để chạy song song an toàn | seed vẫn ra 45,81% → % đúng, số tuyệt đối từng bị nhân đôi |
| 7 | "Hang = DoS" | hang chỉ là vượt timeout | `hang_replay.py` trên bản plain | `results/fuzz/hang_replay.csv` |
| 8 | Mô tả hang JSON là "`[[[…` lồng sâu" | mô tả **không khớp input thật** (`[NaN, nan, Inity…]`) | sửa §6.3 theo kết quả phát lại | như trên |
| 9 | "Clang SA chủ yếu là dead-store" | sai: 75/104 là `insecureAPI`, chỉ 3 dead-store | viết lại §5.1 với phân loại thật | đếm từ HTML của scan-build |
| 10 | "ASan chỉ được nửa coverage" (37,3% vs 18,6% bitmap) | hai build có **mẫu số khác nhau** (9 085 vs 14 446 edge) | ghi chú bảng 2: tính tuyệt đối là 3 390 vs 2 692 edge (+26%) | `fuzzer_stats: total_edges` |
| 11 | "Sampled 20" không có file nào chứng minh | triage chưa được ghi lại | `triage_sample.py` (seed cố định); khi kiểm lại, 1 verdict "DEFECT" bị sửa thành FP vì `skipline()` đã thoát vòng lặp trước | `results/static/triage_sample.csv` |
| 12 | "0 công cụ tĩnh chạm điểm CVE" chưa có tiêu chí | thiếu định nghĩa | `static_cve_sites.py`, ±4 dòng | `results/cve/static_sites.csv` |
| 13 | Thiếu build `jq-1.7-afl` | chưa từng build | `build_jq.sh jq-1.7 afl` | `/build/jq-1.7-afl` |
| 14 | `hang_replay.py` quá chậm (mỗi vòng lặp vô hạn tốn 30 s, ~90 hang, phần lớn trùng nhau) | thiết kế bảo thủ | dừng sớm, lưu 30 dòng đại diện (đủ cả hai target) — **ghi rõ là hạn chế** | `hang_replay.csv` |
| 15 | `collect.sh` lỗi `column: command not found` | image không có `column` | đổi sang `cat` | — |
| 16 | `results/summary/fuzz.csv` bị xóa, `fuzz.csv` thừa ở gốc | thao tác nhầm trước đó | chạy lại `collect.sh`, xóa bản thừa | git diff = 0 so với HEAD |
| 17 | §6.4 ghi "seed payload 9 chữ số, `-len_control=0`, 200–300 s" | **không có file nào chứng minh** (script dùng 0 và 2 chữ số; cả hai log ~200 s) | sửa câu chữ cho khớp file; ghi rõ cờ của lần 2 không được lưu | `rediscover.sh`, `lf_rediscover*.log` |
| 18 | PoC harness của 53427 chỉ được mô tả, không lưu | — | chạy lại và lưu input + log | `results/fuzz/lf_harness_poc/` |
| 19 | "Valgrind không có crash để dùng" đã thành sai | batch C tìm ra crash thật | chạy Memcheck trên bản plain | `results/fuzz/valgrind_50246/` |
| 20 | Phiên bản công cụ sai ("AFL++ 4.x") | ghi theo trí nhớ | lấy từ `--version`: 5.04a, … | `report.md` §4, `README.md` |
| 21 | Chính mình từng nói "bind mount chậm ~5×", "58 exec/s" | đo nhanh, không lưu file | đo lại và lưu: **~2,2×** và **46,6 exec/s**; sửa comment trong script | `blackbox_overhead.txt` |

---

## 5. Những kết luận đã bị sửa (trước → sau)

| Chủ đề | Bản nháp trước | Hiện tại (có file chứng minh) |
|---|---|---|
| Số CVE tái hiện được | 5/6 | **6/6** |
| 53427 vs 50268 | "fix không triệt để" (suy luận) | cùng lỗi gốc; 1.7.1 chỉ nới buffer (ngưỡng 4→10), 1.8 chặn ở parse |
| Grey-box vs black-box (throughput) | ~290× | **~1,5–1,8×** khi giữ nguyên điều kiện |
| Coverage của black-box | "0 coverage mới" | **~38%, ngang AFL** trên target JSON |
| Thuế sanitizer | ~6×, "nửa coverage" | **~17–22×** (phụ thuộc tải); coverage dòng −4,6 điểm % |
| Fuzzing tìm CVE | "không tìm lại được CVE nào" | **Radamsa tìm lại 50246 3/3**, AFL 0/6; 53427 vẫn chưa ai tìm ra |
| Hang / DoS | có DoS do dữ liệu ("JSON lồng sâu") | **không có DoS do dữ liệu**; chỉ filter lặp vô hạn |
| Clang SA | "chủ yếu dead-store" | 72% là `insecureAPI` theo tên hàm |
| Line coverage tuyệt đối | /19 866 dòng | /9 933 dòng (% không đổi) |
| Valgrind | chưa dùng | xác nhận 50246 trên bản plain |

---

## 6. Phương pháp đi từ dữ liệu đến kết luận

1. **Mọi con số đều có file nguồn.** Raw → script tổng hợp → CSV → báo cáo. Số nào chưa có file thì
   đo lại và lưu (ví dụ mục 18, 19, 21 ở §4.2), hoặc xóa khỏi báo cáo.
2. **Đếm ≠ tìm lỗi.** Số cảnh báo chỉ là đầu vào cho triage: mẫu ngẫu nhiên có seed, đọc mã từng chỗ.
3. **Chỉ đổi một biến mỗi lần.** Muốn so A với B thì binary, target, seed, timeout, mức tải phải như
   nhau; nếu không thì chỉ gọi là "tham khảo".
4. **Lặp lại và báo cả khoảng dao động.** 3 lần/cấu hình; báo trung bình + min/max; không bỏ outlier.
5. **Có ground truth.** CVE đối chiếu với advisory và commit vá; tiêm lỗi biết trước đáp án.
6. **Chấm nghiêm.** Theo dòng (±4), 3 mức: đúng / đúng vị trí sai lý do / trượt; dùng cùng tiêu chí cho
   lỗi tiêm và điểm CVE.
7. **Kiểm tra lại chính kết quả "dương tính".** Hang → phát lại trên bản plain; crash → đọc trace để
   xác nhận đúng hàm lỗi; verdict triage → đọc lại mã (đã bắt được 1 verdict sai).
8. **Ghi trung thực kết quả âm tính và các lần tự sửa sai.** Báo cáo nói rõ những kết luận đầu tiên
   nào không đứng vững (§6.2, §6.3, §10.3).
9. **Hedge đúng mức.** "complementary" chứ không phải "disjoint"; "verifies a bounded safety property"
   chứ không phải "proves the fix correct"; "no crash in budget" chứ không phải "hardened".

---

## 7. Hướng dẫn tự kiểm tra

Chuẩn bị: mở Docker Desktop, rồi `docker start jqsec`. Trên Git Bash thêm `MSYS_NO_PATHCONV=1` trước `docker exec`.

| Khẳng định | Mở file | Lệnh chạy lại (≈ thời gian) |
|---|---|---|
| 6/6 CVE, ma trận ●·∅ | `results/cve/matrix.csv` | `docker exec jqsec bash /work/scripts/cve_repro.sh` (≈1 phút) |
| 50246 trên 1.7 | `results/cve/logs/CVE-2023-50246-jq-1.7.log` | `docker exec jqsec /build/jq-1.7-asan/jq . /work/results/cve/poc/cve-2023-50246.json` |
| Ngưỡng 4→10 chữ số | `results/cve/nan_threshold.csv` | `docker exec jqsec bash /work/scripts/nan_threshold.sh` (vài giây) |
| 0 điểm CVE (±4) | `results/cve/static_sites.csv` | `python scripts/static_cve_sites.py results` |
| 20/20 FP | `results/static/triage_sample.csv` | `python scripts/triage_sample.py results` |
| Số cảnh báo tĩnh | `results/summary/static.csv` | `docker exec jqsec bash /work/scripts/collect.sh` |
| Grey ≈ black, thuế ~17–22×, Radamsa 3/3 | `results/fuzz_fair/summary.csv` | `docker exec jqsec bash /work/scripts/fair_compare.sh A 900 3` (B: 15 phút, C: 30 phút) |
| Crash Radamsa = `decToString` | `results/fuzz_fair/C_radamsa_r2/crashes/*.stderr` | `grep "#0" …stderr` |
| Coverage 9 933 dòng | `results/fuzz/coverage.csv` | `docker exec jqsec bash /work/scripts/cov_fast.sh x /work/seeds/filter filter /build/jq-1.8.2-cov /tmp/c.csv` → 45,81% |
| Hang JSON là artifact | `results/fuzz/hang_replay.csv` | `docker exec jqsec /build/jq-1.7.1-plain/jq . <file hang>` |
| Valgrind bắt 50246 | `results/fuzz/valgrind_50246/*.valgrind.log` | `docker exec jqsec valgrind /build/jq-1.7-plain/jq . /work/results/cve/poc/cve-2023-50246.json` |
| libFuzzer 4 308 exec/s | `results/fuzz/lf_parse_latest/libfuzzer.log` (dòng cuối: 3 898 380 execs, 905 s) | chia tay |
| ESBMC FAILED/SUCCESSFUL | `results/esbmc/*.log` | `docker exec jqsec bash /work/scripts/run_esbmc.sh` |
| Tiêm lỗi | `results/injection/static_scored.csv` | `docker exec jqsec bash /work/scripts/injection.sh` (lâu, build lại 4 lần) |

---

## 8. Hạn chế còn lại và việc chưa làm

**Hạn chế về phương pháp (đã ghi trong báo cáo §10.3):**
- Một máy, ngân sách ngắn (900–1 800 s), chỉ 3 lần/cấu hình; bản no-san dao động lớn (394–1 958 exec/s).
- `hang_replay.csv` chỉ có **30/~90** hang (dừng sớm vì phần còn lại là vòng lặp vô hạn trùng nhau);
  file salvaged **không có cột tên file**, chỉ có campaign, kích thước và đoạn input.
- Queue của batch A (AFL và black-box) chỉ nằm trong `/fuzz` của container (`KEEP_QUEUE=0`, black-box
  sinh ~30–60 nghìn file/lần) → các dòng coverage `A_*` chỉ tái lập được khi container còn, hoặc khi chạy lại batch A.
- Cờ chính xác của lần chạy libFuzzer rediscovery thứ 2 không được lưu.
- `results/esbmc/summary.txt` bị cắt bởi `head -6` (không thấy dòng `VERIFICATION` của tokenadd) và
  lặp nội dung 2 lần → đọc các file `.log` để lấy verdict.
- Lỗi tiêm và mô hình ESBMC đều do nhóm tự viết → chỉ mang tính minh họa.
- Seed `bignum.json` vô tình chứa một "near miss" cho 50246 — chính điều đó giúp Radamsa thắng. Đây
  là phát hiện thật nhưng phụ thuộc seed; báo cáo đã nêu rõ cơ chế.

**Việc chưa làm (theo lựa chọn của bạn ngày 2026-12-12):**
- `report/report.html` (artifact đã publish) **đã lỗi thời** ở ~20 chỗ (phần thân vẫn ghi "incomplete",
  "290×", "0 new coverage", "19 866", dù phần abstract đã ghi "6 CVEs"). → Cần tạo lại hoặc xóa trước khi nộp.
- `report/project_review.html` được dựng từ bản PROJECT_REVIEW **cũ** → cũng đã lỗi thời.
- **Chưa commit/push.** Tất cả thay đổi đang nằm trong working tree.
- `report/report_midterm.md`, `report/slides_midterm.md` giữ nguyên như ảnh chụp giữa kỳ, nên vẫn chứa
  các số cũ ("10²–10³×", "incomplete", "19 866", "deep JSON nesting"). Nếu còn nộp lại, cần ghi chú hoặc sửa.
- `git push --force` **không** xóa dữ liệu khỏi GitHub (commit cũ vẫn truy cập được qua SHA). Nếu cần xóa
  hẳn tài liệu bản quyền đã từng đẩy lên: tạo repo mới hoặc liên hệ GitHub Support. Repo hiện đang **private**.

---

## 9. Trạng thái file

**Script mới:** `fair_compare.sh`, `nan_threshold.sh`, `hang_replay.py`, `static_cve_sites.py`, `triage_sample.py`.
**Script đã sửa:** `run_blackbox.sh` (viết lại), `run_afl.sh` (thêm biến môi trường `RESDIR`, `AFL_TMO_MS`,
`AFL_RNG`, `KEEP_QUEUE`), `cov_fast.sh` (sửa lỗi đếm đôi, chạy song song an toàn), `cve_repro.sh`, `collect.sh`.
Tất cả đều LF và đã qua `bash -n` / `ast.parse`.

**Kết quả mới:** `results/cve/{nan_threshold,static_sites}.csv`, `results/static/triage_sample.csv`,
`results/fuzz_fair/` (3,5 MB, chỉ chứa stats/crash/hang, không có queue), `results/fuzz/{hang_replay.csv,
blackbox_overhead.txt, lf_harness_poc/, valgrind_50246/}`.
**Kết quả được tạo lại:** `results/cve/matrix.csv` + logs, `results/summary/cve_matrix.csv`, `results/fuzz/coverage.csv`.

**Tài liệu đã cập nhật:** `report/report.md` (abstract, §4, §5.1, §6.1–6.4, §7, §10, §11), `report/slides.md`
(§8–§11), `README.md`, file này.
