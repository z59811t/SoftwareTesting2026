# 以覆蓋率導向模糊測試檢驗 libpng

Software Testing 期末專案（類別 2：資安測試）
第 24 組　董哲瑋　315553034

用 libFuzzer 與 AFL++ 對 PNG 官方函式庫 [libpng](https://github.com/pnggroup/libpng) 做模糊測試（fuzzing），比較引擎、字典、種子、harness 四個選擇對覆蓋率的影響，並在舊版 v1.6.35 上重現 CVE-2019-7317。

## 1. 環境需求

需要 x86-64 的 Ubuntu 或 WSL2（Ubuntu）。

| 項目 | 24 小時實驗使用 | 安裝步驟另外驗證過的環境 |
|---|---|---|
| 作業系統 | WSL2（Ubuntu） | Ubuntu 24.04 |
| Clang／LLVM | 20 | 18.1.3 |
| AFL++ | 4.33c | 4.09c |
| libpng | v1.6.59（對照實驗）、v1.6.35（重現漏洞） | 相同 |

## 2. 安裝

安裝套件：

```bash
sudo apt update
sudo apt install -y git clang llvm afl++ moreutils zlib1g-dev autoconf automake libtool make python3
```

下載本專案。腳本預設專案放在 `~/libpng-fuzzing`，請 clone 到這個位置：

```bash
git clone https://github.com/z59811t/SoftwareTesting2026 ~/libpng-fuzzing
cd ~/libpng-fuzzing
```

下載兩個版本的 libpng，資料夾名稱要和下面一致：

```bash
git clone --depth 1 -b v1.6.59 https://github.com/pnggroup/libpng libpng-new
git clone --depth 1 -b v1.6.35 https://github.com/pnggroup/libpng libpng-old
```

> 如果要放在別的位置，每次執行時加上 `ROOT`，例如 `ROOT=$PWD ./fuzz_lab.sh build`。

## 3. 如何執行（How to run）

所有指令都在 `~/libpng-fuzzing` 底下執行。

### 3.1 建置

```bash
./fuzz_lab.sh build       # v1 harness、官方 harness、AFL++ 版本、覆蓋率版本
./fuzz_lab.sh build-v2    # 第二版 harness
./fuzz_lab.sh build-old   # 舊版 v1.6.35
```

執行檔會放在 `bin/`。

### 3.2 直接看實驗結果（不用跑 fuzzing）

覆蓋率報告已經在 repo 裡，這個指令會列出所有條件的讀取路徑行覆蓋率：

```bash
./fuzz_lab.sh readpath
```

### 3.3 短時間試跑

跑 60 秒，量測覆蓋率，再列出結果：

```bash
TIME=60 ./fuzz_lab.sh B.dict
RUN=$(ls -d experiments/results/B/dict/run* | sort -V | tail -1)
./fuzz_lab.sh cov $RUN/corpus my_B_dict
./fuzz_lab.sh readpath
```

表格最後會多出一列 `my_B_dict`。每次執行會自動編號成下一個 `runN`，不會覆蓋 repo 裡原有的結果。

### 3.4 完整實驗

正式實驗每個條件跑 24 小時，前面加上 `TIME=86400`，例如 `TIME=86400 ./fuzz_lab.sh B.dict`。

| 條件 | harness | 種子 | 字典 | 量測覆蓋率的指令 |
|---|---|---|---|---|
| `A.lf` | v1 | 精選 354 個檔 | 無 | `cov` |
| `A.afl` | v1（AFL++） | 精選 354 個檔 | 無 | `cov` |
| `B.dict` | v1 | 精選 354 個檔 | 有 | `cov` |
| `C.single` | v1 | 一張合法 PNG | 無 | `cov` |
| `C.empty` | v1 | 空 | 無 | `cov` |
| `D.official` | OSS-Fuzz `libpng_read_fuzzer` | 精選 354 個檔 | 有 | `cov-official` |
| `E.v2` | v2 | 精選 354 個檔 | 有 | `cov-v2` |
| `E.v2.empty` | v2 | 空 | 無 | `cov-v2` |

- `A.lf` 同時當作 B 組的「無字典」和 C 組的「精選種子」；`B.dict` 同時當作 D 組的「自寫 harness」，因為設定完全相同。
- 量測指令的格式是 `./fuzz_lab.sh <量測指令> <語料庫資料夾> <名稱>`。libFuzzer 的語料庫在 `runN/corpus`，AFL++ 的在 `runN/default/queue`。
- 執行 `A.afl` 前，先跑一次 `echo core | sudo tee /proc/sys/kernel/core_pattern`，否則 AFL++ 可能會拒絕啟動。

## 4. 重現 CVE-2019-7317

這是 `png_image_free` 的 use-after-free（CWE-416，CVSS 3.1 基本分數 5.3），影響 1.6.37 以前的 1.6.x。任何輸入都會觸發，包括合法的 PNG：

```bash
./fuzz_lab.sh build-old
ASAN_OPTIONS=detect_stack_use_after_return=1 ./bin/fuzz_old seeds/basn0g02.png
```

預期輸出（節錄）：

```
ERROR: AddressSanitizer: stack-use-after-return
    #0 ... in png_safe_execute .../libpng-old/pngerror.c:954
    #1 ... in png_image_free .../libpng-old/png.c:4598
```

同一張圖在 v1.6.59 上不會出錯：

```bash
ASAN_OPTIONS=detect_stack_use_after_return=1 ./bin/fuzz_new seeds/basn0g02.png
```

另一個觸發檔 `crashes/uaf.png` 只有 45 bytes，當時的完整 ASan 報告在 `crashes/CVE-2019-7317_asan.log`。

## 5. 主要結果

libpng v1.6.59，每個條件 24 小時。讀取路徑行覆蓋率＝libpng 扣掉 4 個只負責寫入的檔案後，13,030 行中被執行到的比例。

| 條件 | 覆蓋率 |
|---|---|
| `E.v2` | 74.23% |
| `E.v2.empty` | 64.05% |
| `D.official` | 39.97% |
| `B.dict` | 36.16% |
| `A.lf` | 32.71%、33.90%（兩次） |
| `A.afl` | 29.63% |
| `C.single` | 29.57% |
| `C.empty` | 6.42% |

- v1.6.59 沒有出現崩潰，本專案沒有發現新漏洞。
- v1.6.35 執行 6 次，6 次都重現 CVE-2019-7317。

## 6. 檔案說明

| 路徑 | 內容 |
|---|---|
| `fuzz_lab.sh` | 建置、執行、量測的自動化腳本；`./fuzz_lab.sh help` 列出所有指令 |
| `harness/fuzz_png.c` | v1 harness：簡化 API，一律輸出 RGBA |
| `harness/fuzz_png_v2.c` | v2 harness：低階 API、`png_get_*`、像素轉換、多種輸出格式 |
| `seeds/` | 354 個精選種子，其中 51 張來自 [PngSuite](http://www.schaik.com/pngsuite/) |
| `experiments/png.dict` | 字典：PNG 檔頭與 27 種 chunk 名稱（取自 AFL） |
| `experiments/parse_cov.py` | 把執行紀錄轉成覆蓋率時間序列與圖 |
| `experiments/results/` | 各條件的執行紀錄 `run.log` |
| `experiments/results/coverage/` | 各條件的 llvm-cov 報告；`X_` 開頭的是交叉重播 |
| `experiments/results/old/` | v1.6.35 的崩潰時間紀錄 |
| `crashes/` | CVE-2019-7317 的觸發檔與 ASan 報告 |

## 7. 注意事項

- 24 小時產生的語料庫檔案太多，沒有放進 repo，只保留執行紀錄與覆蓋率報告。
- fuzzing 有隨機性，重跑的數字會略有不同。不同版本的 Clang 計算的總行數也可能差幾行。
- `C/single/run1` 無效：當時選到的種子是截斷的檔案，不是合法 PNG。請以 `run2` 為準。
