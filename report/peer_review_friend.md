# Rà soát dự án — Static & Dynamic Security Analysis of `jq`

*Nhận xét độc lập (từ một người bạn) dựa trên bản tóm tắt dự án và script `run_blackbox.sh`.
Chưa đối chiếu trực tiếp với các file trong `results/` — mỗi mục dưới đây kèm cách tự kiểm tra.*
*Lưu lại ngày 2026-12-12 để xử lý; nội dung giữ nguyên lời người nhận xét.*

---

## Phần A — Nhận xét tổng thể

### A.1 Điểm làm tốt

- **Vượt yêu cầu đề:** 9 công cụ (4 tĩnh, 4 động, ESBMC) so với yêu cầu tối thiểu 3; đã làm các mục tùy chọn (đối chiếu CVE, tiêm lỗi, test bản cũ, đổi cấu hình CMPLOG).
- **Truy vết được:** mọi con số đi từ `results/` → `collect.sh` → CSV → báo cáo.
- **Thí nghiệm đối chứng:** đổi một biến mỗi lần (ASan on/off, CMPLOG on/off).
- **Chấm điểm nghiêm:** mức dòng (±4), 3 mức true / location-only / missed.
- **Trung thực với kết quả âm tính** và hedge đúng mực cho ESBMC ("bounded safety property", không "proves fix correct").
- **Sửa throughput libFuzzer đúng:** ở fork mode, `exec/s` in ra chỉ là tốc độ của job con cuối, không phải tổng.

### A.2 Vấn đề nghiêm trọng (ảnh hưởng kết luận)

| # | Vấn đề | Vì sao sai / yếu | Cách sửa |
|---|--------|------------------|----------|
| 1 | **Black-box ~4 exec/s, "chênh ~290×"** | So black-box chạy bản **ASan+UBSan** với AFL **không sanitizer**; timeout khác nhau (3s vs mặc định AFL). Tốc độ 4 exec/s phản ánh script, không phải chiến lược fuzz. | Xem Phần B. So với AFL-ASan (197 exec/s × 900s ≈ 177k execs → tỉ lệ ~48×), cùng timeout. |
| 2 | **"CVE-2023-50246 không có reproducer"** | Sai. Advisory GHSA-686w-5m7m-54vc có PoC: file input (link tới repo `SEU-SSL/Poc`), chạy `./jq . poc` → ASan báo heap-buffer-overflow WRITE 1 byte trong `decToString`. Tên file PoC (`id_000000,sig_06,...,op_splice`) cho thấy đây là crash do AFL tìm ra. | Tải PoC, tái hiện trên 1.7 (ASan) và kiểm tra 1.7.1 hết lỗi. Đưa chi tiết "AFL với filter `.` từng tìm ra lỗi này" vào báo cáo. |
| 3 | **"CVE-2024-53427 vẫn sống trên 1.7.1 → bản vá 50268 chưa triệt để"** | Advisory ghi rõ ảnh hưởng jq **đến hết 1.7.1** → đây là xác nhận advisory, không phải phát hiện. Phần "vá chưa triệt để" là suy luận chưa có bằng chứng ở mức code. | Hoặc chứng minh cùng nguyên nhân gốc (so commit vá 50268 với đường lỗi 53427), hoặc sửa thành "cả hai liên quan xử lý NaN trong decNumber". Kiểm tra ma trận: Debian ghi jq 1.6 *not affected* (code lỗi đưa vào sau) → dòng 1.5/1.6 phải là "không ảnh hưởng". |
| 4 | **"0 crash bộ nhớ trên bản mới"** | Là điều dự đoán được: OSS-Fuzz fuzz jq liên tục, 15 phút khó tìm lỗi mới. | Thí nghiệm có giá trị hơn: **fuzz jq 1.7, đo thời gian tìm lại các CVE**. Kiểm tra `fuzz_plan.sh` đã fuzz những bản nào. |
| 5 | **1 lần chạy/cấu hình, 900s** | Chênh 64.7% vs 60.1% từ 1 lần chạy chưa đủ kết luận. jq biên dịch builtin lúc khởi động nên phần lớn coverage có ngay từ seed. | Chạy 3–5 lần, báo trung bình + khoảng dao động. Đo **coverage chỉ của seed** làm mốc, báo phần tăng thêm. |

### A.3 Vấn đề mức trung bình

6. **Semgrep = 0 cảnh báo** — đáng ngờ. Bộ luật C của Semgrep hạn chế. Kiểm tra log: luật có được nạp, file có được quét không. Nếu không → ghi "không áp dụng hiệu quả cho C".
7. **ASan 4/4 lỗi tiêm** — nếu chạy với input kích hoạt sẵn thì đây là đo ASan *khi đã có trigger*, không phải fuzzer *tìm ra* lỗi. n = 4, lỗi do agent tự chọn; bug2 thiết kế để không có tên hàm nguy hiểm nên công cụ pattern miss là đương nhiên → trình bày như minh họa, không phải thống kê.
8. **libFuzzer 4308 vs AFL 1180 exec/s** — khác target (harness chỉ parse vs toàn bộ binary jq), không so trực tiếp.
9. **Hang ≠ DoS** — với AFL, hang chỉ là vượt timeout; bản ASan chậm dễ báo nhầm. Chạy lại bằng bản plain, timeout dài; nếu vẫn treo thì chỉ ra input cụ thể (vd. JSON lồng sâu).
10. **Triage tĩnh mẫu 20** — nêu cách chọn mẫu (ngẫu nhiên?), số cảnh báo mỗi công cụ. "0 công cụ chạm điểm CVE" cần tiêu chí rõ (vd. ±4 dòng như phần tiêm lỗi).

### A.4 Lỗi nhỏ

- Mục 6 của bản tóm tắt ghi "Static 79–105", không khớp mục 3.1 (cppcheck 9–13 · Clang SA 57–105 · Flawfinder 79–100).
- `report.html` cũ → cập nhật hoặc xóa trước khi nộp.
- `git push --force` **không** xóa hẳn dữ liệu trên GitHub (commit cũ vẫn truy cập được qua SHA). Nếu đã đẩy tài liệu bản quyền: tạo lại repo mới hoặc liên hệ GitHub Support.
- Đoạn "tác vụ phụ" cuối bản tóm tắt không thuộc dự án → bỏ.

### A.5 Rủi ro khi thuyết trình

Phạm vi rộng (5 bản × 7 biến thể × 9 công cụ). Câu hỏi dễ gặp: *vì sao ASan chậm 6×? vì sao black-box chỉ 4 exec/s? vì sao 50246 không tái hiện?* Mỗi thành viên phải tự giải thích được phần mình trình bày.

### A.6 Thứ tự sửa đề xuất

1. Sửa và chạy lại black-box (Phần B).
2. Tái hiện CVE-2023-50246 từ PoC.
3. Sửa câu kết luận CVE-2024-53427 + ma trận 1.5/1.6.
4. Fuzz jq 1.7 để đo khả năng tìm lại CVE.
5. Các mục 6–10, rồi lỗi nhỏ.

---

## Phần B — Phân tích `run_blackbox.sh`

### B.1 Lỗi phương pháp

**(1) So sánh không cùng điều kiện.** Script chạy `$B/jq` của bản ASan+UBSan, nhưng báo cáo so với AFL no-san (1.08M execs). Phép so đúng là với AFL-ASan, cùng timeout.

**(2) "Black-box 0 coverage mới" có thể là hệ quả của script.** Script chỉ lưu input gây crash; input thường bị ghi đè trong `$OUT/cur`. Black-box có 0 crash → không có input nào để replay trên bản coverage. Cần mở `cov_fast.sh` kiểm tra coverage black-box được đo từ đâu.

### B.2 Vì sao chỉ ~4 exec/s

| Nghi phạm | Giải thích | Kiểm tra |
|-----------|-----------|----------|
| Timeout 3s + nhiều hang | Mỗi hang tốn trọn 3s; ~250 hang là hết 900s. Mode `filter` dễ sinh vòng lặp vô hạn (`range` số lớn, `recurse`). | `hangs=` trong `stats.txt`; nếu hangs × 3 ≈ 900 → đúng nguyên nhân. |
| `$B/jq` là libtool wrapper | Mỗi lần chạy khởi động thêm một shell script. | `head -c4 $B/jq` có phải `\x7fELF` không. |
| Tranh CPU | Chạy song song với fuzzer khác. | Xem lịch chạy trong `fuzz_plan.sh`. |
| Radamsa sinh file lớn | Đột biến lặp đoạn dữ liệu nhiều lần → jq ASan xử lý chậm. | Xem kích thước file sinh ra. |

Đo nhanh tốc độ thật khi không có hang:

```bash
cat results/fuzz/<name>/stats.txt
head -c4 /build/jq-1.8.2-asan/jq | od -c
time (for i in $(seq 50); do
  radamsa seeds/a.json > /tmp/c
  timeout 3 $B/jq . /tmp/c >/dev/null 2>&1
done)
```

### B.3 Lỗi nhỏ trong script

- **Hang không được lưu** → kết luận "tìm ra DoS" từ black-box không kiểm chứng được.
- **`cp ... input.json || true` nuốt lỗi** → nếu thiếu file, mọi lần chạy mode `filter` thoát ngay vì "không mở được file", thí nghiệm vô nghĩa mà không ai biết.
- **Hết bộ nhớ bị đếm là crash.** Với `allocator_may_return_null=1`, ASan in `WARNING: AddressSanitizer failed to allocate...` (khớp grep `AddressSanitizer`), rồi jq báo `cannot allocate memory` và `abort()` (rc 134 ≥ 128) → bị tính là crash.

### B.4 Script đã sửa

```bash
#!/usr/bin/env bash
# Black-box mutational fuzzing loop (no coverage feedback).
#   usage: run_blackbox.sh <name> <asan-build-dir> <radamsa|zzuf> <json|filter> <seconds> <seed-dir> [timeout_s]
# Each iteration: pick a random seed, mutate it, run the ASan/UBSan jq.
# Saves EVERY generated input (for coverage replay), every hang, and every real crash.
# OOM aborts are counted separately and are not treated as crashes.
set -uo pipefail
NAME=$1; B=$2; MUT=$3; MODE=$4; SECS=$5; SEEDS=$6; TMO=${7:-1}   # 1s = AFL -t 1000
OUT=/fuzz/$NAME; R=/work/results/fuzz/$NAME
rm -rf "$OUT" "$R/crashes" "$R/hangs"
mkdir -p "$OUT/queue" "$R/crashes" "$R/hangs"

# --- sanity checks: fail loudly instead of running a meaningless experiment ---
[ "$(head -c4 "$B/jq")" = $'\x7fELF' ] || { echo "ERROR: $B/jq is not an ELF binary (libtool wrapper?)" >&2; exit 1; }
if [ "$MODE" = filter ]; then
  cp /work/seeds/input.json /fuzz/input.json
  [ -s /fuzz/input.json ] || { echo "ERROR: missing /fuzz/input.json" >&2; exit 1; }
fi

export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:malloc_limit_mb=1024:max_allocation_size_mb=1024
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
mapfile -t S < <(ls "$SEEDS"/*)
end=$(( $(date +%s) + SECS )); n=0; hangs=0; crashes=0; oom=0
echo "[$(date -u +%FT%TZ)] start $NAME mutator=$MUT mode=$MODE timeout=${TMO}s build=$B" > "$R/cmd.txt"

while [ "$(date +%s)" -lt "$end" ]; do
  seed=${S[$((RANDOM % ${#S[@]}))]}
  if [ "$MUT" = radamsa ]; then radamsa -s $RANDOM$RANDOM "$seed" > "$OUT/cur" 2>/dev/null
  else zzuf -s $RANDOM$RANDOM -r 0.001:0.05 < "$seed" > "$OUT/cur" 2>/dev/null; fi

  if [ "$MODE" = json ]; then timeout "$TMO" "$B/jq" . "$OUT/cur" >/dev/null 2>"$OUT/err"
  else timeout "$TMO" "$B/jq" -f "$OUT/cur" /fuzz/input.json >/dev/null 2>"$OUT/err"; fi
  rc=$?; n=$((n+1))

  cp "$OUT/cur" "$OUT/queue/id_$(printf %07d $n)"          # keep every input for coverage replay

  if [ $rc -eq 124 ]; then
    hangs=$((hangs+1)); cp "$OUT/cur" "$R/hangs/id_$(printf %06d $hangs)"
  elif grep -qE "cannot allocate memory|failed to allocate" "$OUT/err"; then
    oom=$((oom+1))                                          # resource limit, not a memory-safety bug
  elif [ $rc -ge 128 ] || grep -qE "AddressSanitizer|runtime error" "$OUT/err"; then
    crashes=$((crashes+1)); id=$(printf %06d $crashes)
    cp "$OUT/cur" "$R/crashes/id_$id"; cp "$OUT/err" "$R/crashes/id_$id.stderr"
  fi
done

{ echo "execs=$n"; echo "secs=$SECS"; echo "timeout_s=$TMO"
  echo "execs_per_sec=$(echo "scale=1; $n/$SECS" | bc)"
  echo "crashing_inputs=$crashes"; echo "hangs=$hangs"; echo "oom=$oom"
  echo "approx_secs_lost_to_hangs=$((hangs*TMO))"; } | tee "$R/stats.txt"
```

### B.5 Chạy lại cho công bằng

1. AFL-ASan và black-box: **cùng bản ASan, cùng seed, cùng timeout** (AFL `-t 1000`, script `timeout_s=1`), cùng 900s, cùng số core.
2. Replay `"$OUT/queue/"` của black-box qua `cov_fast.sh` → số coverage thật.
3. Chạy lại mỗi hang bằng bản plain với timeout dài (vd. 30s) trước khi gọi là DoS.
4. Cập nhật `results/summary/fuzz.csv` và câu kết luận trong báo cáo: tỉ lệ execs so với AFL-ASan, coverage so với mốc seed.
