#!/usr/bin/env bash
# fuzz_lab.sh — build and run the four comparison experiments (A-D)
# for the libpng fuzzing term project.
# Usage:  ./fuzz_lab.sh <command>      (run ./fuzz_lab.sh help)
set -euo pipefail

# ---------------- config (edit if your paths differ) ----------------
ROOT="${ROOT:-$HOME/libpng-fuzzing}"
HARNESS="$ROOT/harness/fuzz_png.c"
LIBNEW="$ROOT/libpng-new"                 # latest libpng source tree
LIBOLD="${LIBOLD:-$ROOT/libpng-old}"      # vulnerable libpng (v1.6.35) source tree
BIN="$ROOT/bin"
SEEDS="$ROOT/seeds"                       # curated pngsuite seeds (already populated)
DICT="$ROOT/experiments/png.dict"
RES="$ROOT/experiments/results"

# run length and repetitions — START SMALL, then scale up.
# smoke test:  TIME=120 REPS=1 ./fuzz_lab.sh B
# real runs:   TIME=86400 REPS=3 ./fuzz_lab.sh all
USER_TIME="${TIME:-}"; USER_REPS="${REPS:-}"   # remember what the user explicitly set
TIME="${TIME:-3600}"       # seconds per fuzzing run
REPS="${REPS:-1}"          # repetitions per condition

CLANG="${CLANG:-clang}"
CLANGXX="${CLANGXX:-clang++}"
JOBS="$(nproc)"

log(){ printf '\n\033[1;34m[fuzz_lab]\033[0m %s\n' "$*"; }
die(){ printf '\n\033[1;31m[fuzz_lab] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }
need_new(){ [ -x "$BIN/fuzz_new" ] || die "fuzz_new missing -> ./fuzz_lab.sh build"; }

# ---------------- dependencies ----------------
deps(){
  log "checking dependencies"
  command -v "$CLANG" >/dev/null || die "clang not found"
  command -v ts >/dev/null || die "ts not found -> sudo apt install -y moreutils"
  [ -f "$HARNESS" ] || die "harness not found at $HARNESS"
  [ -d "$LIBNEW" ]  || die "libpng-new not found at $LIBNEW"
  mkdir -p "$BIN" "$RES" "$ROOT/experiments"
  log "ok"
}

# rebuild libpng-new in place with a given compiler + flags
build_lib(){   # $1=CC  $2=CFLAGS  [$3=source tree, default libpng-new]
  ( cd "${3:-$LIBNEW}"
    [ -f configure ] || ./autogen.sh >/dev/null 2>&1
    make clean >/dev/null 2>&1 || true
    CC="$1" CFLAGS="$2" ./configure --disable-shared >/dev/null
    make -j"$JOBS" >/dev/null )
}

# ---------------- build all binaries ----------------
build(){
  deps
  # 1) libFuzzer + sanitizers -> custom harness AND official harness
  log "building libpng (libFuzzer + ASan/UBSan)"
  build_lib "$CLANG" "-g -O1 -fsanitize=fuzzer-no-link,address,undefined"
  local LIB="$LIBNEW/.libs/libpng16.a"

  log "linking fuzz_new (custom harness)"
  "$CLANG" -g -O1 -fsanitize=fuzzer,address,undefined -I"$LIBNEW" \
     "$HARNESS" "$LIB" -lz -o "$BIN/fuzz_new"

  if [ -f "$LIBNEW/contrib/oss-fuzz/libpng_read_fuzzer.cc" ]; then
    log "linking fuzz_official (OSS-Fuzz harness)"
    "$CLANGXX" -g -O1 -fsanitize=fuzzer,address,undefined -I"$LIBNEW" \
       "$LIBNEW/contrib/oss-fuzz/libpng_read_fuzzer.cc" "$LIB" -lz -o "$BIN/fuzz_official"
  else
    log "WARNING: official harness source missing; experiment D (official) unavailable"
  fi

  # 2) coverage instrumentation -> fuzz_cov
  log "building libpng (coverage instrumentation)"
  build_lib "$CLANG" "-g -O1 -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer-no-link"
  "$CLANG" -g -O1 -fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping -I"$LIBNEW" \
     "$HARNESS" "$LIBNEW/.libs/libpng16.a" -lz -o "$BIN/fuzz_cov"

  # 3) AFL++ instrumentation -> fuzz_afl
  if command -v afl-clang-fast >/dev/null; then
    log "building libpng (AFL++ instrumentation)"
    build_lib "afl-clang-fast" "-g -O1"
    local DRIVER
    DRIVER="$(find /usr -name 'libAFLDriver.a' 2>/dev/null | head -1 || true)"
    [ -n "$DRIVER" ] || die "libAFLDriver.a not found (AFL++ driver); install afl++"
    log "linking fuzz_afl (driver: $DRIVER)"
    afl-clang-fast -g -O1 -I"$LIBNEW" "$HARNESS" "$LIBNEW/.libs/libpng16.a" "$DRIVER" -lz -lm -lstdc++ -o "$BIN/fuzz_afl"
  else
    log "WARNING: afl-clang-fast missing; experiment A (AFL side) unavailable -> sudo apt install -y afl++"
  fi

  log "build complete:"; ls -1 "$BIN"
}

# ---------------- prepare dict + seed corpora ----------------
prep(){
  deps
  if [ ! -f "$DICT" ]; then
    if [ -f "$LIBNEW/contrib/oss-fuzz/png.dict" ]; then cp "$LIBNEW/contrib/oss-fuzz/png.dict" "$DICT"
    else die "png.dict not found; copy one into $DICT (AFL++ ships dictionaries/png.dict)"; fi
  fi
  [ -n "$(ls -A "$SEEDS" 2>/dev/null || true)" ] || die "seeds dir $SEEDS is empty"
  mkdir -p "$ROOT/experiments/seeds_single" "$ROOT/experiments/seeds_empty"
  rm -f "$ROOT/experiments/seeds_single/"*
  local one; one="$(ls -S "$SEEDS" | tail -1)"       # smallest seed = one representative
  cp "$SEEDS/$one" "$ROOT/experiments/seeds_single/"
  log "prep done: dict ready; single seed=$one; empty corpus ready"
}

# ---------------- libFuzzer runner ----------------
run_lf(){   # <label> <binary> <seeddir> <dict:0|1>
  local label="$1" bin="$2" seed="$3" usedict="$4"
  local dictarg=(); [ "$usedict" = "1" ] && dictarg=(-dict="$DICT")
  local base="$RES/$label" start=1 r out
  while [ -e "$base/run$start" ]; do start=$((start+1)); done   # next free run index: never overwrite
  for r in $(seq "$start" $((start+REPS-1))); do
    out="$base/run$r"; mkdir -p "$out/corpus" "$out/crashes"
    if [ -n "$(ls -A "$seed" 2>/dev/null || true)" ]; then cp "$seed"/* "$out/corpus"/ 2>/dev/null || true; fi
    log "[$label] run $r (time=${TIME}s dict=$usedict seeds=$(basename "$seed"))"
    ASAN_OPTIONS=detect_stack_use_after_return=1 \
    "$bin" "$out/corpus" "${dictarg[@]}" $(case "$bin" in *fuzz_official) echo -close_fd_mask=2;; esac) \
        -max_total_time="$TIME" -print_final_stats=1 \
        -artifact_prefix="$out/crashes/" \
      2>&1 | ts -s '%.s' | tee "$out/run.log" || true
  done
}

# ---------------- AFL++ runner ----------------
run_afl(){  # <label> <seeddir> <dict:0|1>
  local label="$1" seed="$2" usedict="$3"
  command -v afl-fuzz >/dev/null || die "afl-fuzz not found"
  [ -x "$BIN/fuzz_afl" ] || die "fuzz_afl missing -> ./fuzz_lab.sh build"
  if [ -w /proc/sys/kernel/core_pattern ]; then echo core | sudo tee /proc/sys/kernel/core_pattern >/dev/null 2>&1 || true; fi
  export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
  local sd="$seed"
  [ -n "$(ls -A "$sd" 2>/dev/null || true)" ] || sd="$ROOT/experiments/seeds_single"  # AFL needs non-empty input
  local dictarg=(); [ "$usedict" = "1" ] && dictarg=(-x "$DICT")
  local base="$RES/$label" start=1 r out
  while [ -e "$base/run$start" ]; do start=$((start+1)); done   # next free run index: never overwrite
  for r in $(seq "$start" $((start+REPS-1))); do
    out="$base/run$r"; mkdir -p "$out"
    log "[$label] run $r (time=${TIME}s)"
    timeout "${TIME}s" afl-fuzz -i "$sd" -o "$out" "${dictarg[@]}" -- "$BIN/fuzz_afl" || true
  done
}

# ---------------- the four experiments ----------------
# A: engine comparison (dict held OFF on both sides for fairness)
exp_A(){ prep; [ -x "$BIN/fuzz_new" ] || die "run build first"
  run_lf "A/libfuzzer" "$BIN/fuzz_new" "$SEEDS" 0
  if [ -x "$BIN/fuzz_afl" ]; then run_afl "A/afl" "$SEEDS" 0; else log "skip AFL side (fuzz_afl missing)"; fi; }

# B: dictionary effect (libFuzzer, curated seeds)
exp_B(){ prep; [ -x "$BIN/fuzz_new" ] || die "run build first"
  run_lf "B/nodict" "$BIN/fuzz_new" "$SEEDS" 0
  run_lf "B/dict"   "$BIN/fuzz_new" "$SEEDS" 1; }

# C: seed-corpus effect (libFuzzer, dict held OFF so seeds are the only knowledge)
exp_C(){ prep; [ -x "$BIN/fuzz_new" ] || die "run build first"
  run_lf "C/curated" "$BIN/fuzz_new" "$SEEDS" 0
  run_lf "C/single"  "$BIN/fuzz_new" "$ROOT/experiments/seeds_single" 0
  run_lf "C/empty"   "$BIN/fuzz_new" "$ROOT/experiments/seeds_empty" 0; }

# D: harness comparison (libFuzzer, curated seeds, dict held ON)
exp_D(){ prep; [ -x "$BIN/fuzz_new" ] || die "run build first"
  run_lf "D/custom" "$BIN/fuzz_new" "$SEEDS" 1
  [ -x "$BIN/fuzz_official" ] || die "fuzz_official missing (official harness not built)"
  run_lf "D/official" "$BIN/fuzz_official" "$SEEDS" 1; }

# ---------------- coverage of a corpus ----------------
cov(){   # <corpus_dir> <name>
  deps; [ -x "$BIN/fuzz_cov" ] || die "fuzz_cov missing -> ./fuzz_lab.sh build"
  local corpus="${1:?usage: ./fuzz_lab.sh cov <corpus_dir> <name>}" name="${2:-coverage}"
  local out="$RES/coverage/$name"; mkdir -p "$out"
  (
    LLVM_PROFILE_FILE="$out/cov.profraw" "$BIN/fuzz_cov" "$corpus" -runs=0
    llvm-profdata merge -sparse "$out/cov.profraw" -o "$out/cov.profdata"
    llvm-cov report "$BIN/fuzz_cov" -instr-profile="$out/cov.profdata" | tee "$out/summary.txt"
    llvm-cov show "$BIN/fuzz_cov" -instr-profile="$out/cov.profdata" -format=html > "$out/coverage.html" )
  log "coverage: $out/summary.txt  +  $out/coverage.html"
}

# ---------------- old version (v1.6.35): time-to-first-crash ----------------
build_old(){
  deps; [ -d "$LIBOLD" ] || die "old libpng not found at $LIBOLD  (set LIBOLD=/path/to/libpng-1.6.35)"
  log "building OLD libpng at $LIBOLD (libFuzzer + ASan/UBSan)"
  build_lib "$CLANG" "-g -O1 -fsanitize=fuzzer-no-link,address,undefined" "$LIBOLD"
  "$CLANG" -g -O1 -fsanitize=fuzzer,address,undefined -I"$LIBOLD" \
     "$HARNESS" "$LIBOLD/.libs/libpng16.a" -lz -lm -o "$BIN/fuzz_old"
  log "built $BIN/fuzz_old"
}

old_run(){   # <condition> <seeddir>   -> 3 runs (default), 30 min cap each, then prints the table
  [ -x "$BIN/fuzz_old" ] || die "fuzz_old missing -> ./fuzz_lab.sh build-old"
  TIME="${USER_TIME:-1800}"; REPS="${USER_REPS:-3}"
  local base="$RES/old/$1" before=1
  while [ -e "$base/run$before" ]; do before=$((before+1)); done
  run_lf "old/$1" "$BIN/fuzz_old" "$2" 0
  local r; for r in $(seq "$before" $((before+REPS-1))); do echo "$TIME" > "$base/run$r/limit"; done
  old_table
}

old_table(){   # summarise every run under results/old into a markdown table
  local out="$RES/old/time_to_crash.md" cond d run lim line secs kind
  [ -d "$RES/old" ] || die "no old-version runs yet"
  { echo "| condition | run | time to first crash (s) | crash type |"
    echo "|---|---|---|---|"
    for cond in "$RES"/old/*/; do
      [ -d "$cond" ] || continue
      for d in $(ls -d "$cond"run* 2>/dev/null | sort -V); do
        run="$(basename "$d")"; lim="$(cat "$d/limit" 2>/dev/null || echo '?')"
        line="$(grep -m1 -E 'ERROR: (AddressSanitizer|libFuzzer)' "$d/run.log" 2>/dev/null || true)"
        if [ -n "$line" ] && [ -n "$(ls -A "$d/crashes" 2>/dev/null || true)" ]; then
          secs="$(printf '%s' "$line" | awk '{printf "%.1f", $1}')"
          kind="$(printf '%s' "$line" | sed -E 's/.*ERROR: //; s/ on address.*//; s/ \(pid.*//')"
        else secs=">$lim"; kind="no crash within limit"; fi
        echo "| $(basename "$cond") | $run | $secs | $kind |"
      done
    done
    echo; echo "| condition | runs | crashed | median (s) | min (s) | max (s) |"; echo "|---|---|---|---|---|---|"
    for cond in "$RES"/old/*/; do
      [ -d "$cond" ] || continue
      local n=0 times=()
      for d in "$cond"run*; do
        [ -d "$d" ] || continue; n=$((n+1))
        line="$(grep -m1 -E 'ERROR: (AddressSanitizer|libFuzzer)' "$d/run.log" 2>/dev/null || true)"
        if [ -n "$line" ] && [ -n "$(ls -A "$d/crashes" 2>/dev/null || true)" ]; then times+=("$(printf '%s' "$line" | awk '{printf "%.1f", $1}')"); fi
      done
      if [ "${#times[@]}" -gt 0 ]; then
        printf '%s\n' "${times[@]}" | sort -n | awk -v c="$(basename "$cond")" -v n="$n" \
          '{a[NR]=$1} END{m=(NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2; printf "| %s | %d | %d | %.1f | %.1f | %.1f |\n", c, n, NR, m, a[1], a[NR]}'
      else echo "| $(basename "$cond") | $n | 0 | - | - | - |"; fi
    done
  } > "$out"
  cat "$out"; log "table saved: $out"
}

# ---------------- dispatch ----------------
cmd="${1:-help}"; shift || true
case "$cmd" in
  deps)  deps;;
  build) build;;
  prep)  prep;;
  # whole experiments: run every condition once; each call ADDS a new run (never overwrites)
  A) exp_A;;  B) exp_B;;  C) exp_C;;  D) exp_D;;
  # single conditions: run ONE condition (one 24h run per call) — ideal for one-day-at-a-time
  A.lf|A.libfuzzer) prep; need_new;   run_lf  "A/libfuzzer" "$BIN/fuzz_new" "$SEEDS" 0;;
  A.afl)            prep;             run_afl "A/afl" "$SEEDS" 0;;
  B.nodict)         prep; need_new;   run_lf  "B/nodict" "$BIN/fuzz_new" "$SEEDS" 0;;
  B.dict)           prep; need_new;   run_lf  "B/dict"   "$BIN/fuzz_new" "$SEEDS" 1;;
  C.curated)        prep; need_new;   run_lf  "C/curated" "$BIN/fuzz_new" "$SEEDS" 0;;
  C.single)         prep; need_new;   run_lf  "C/single"  "$BIN/fuzz_new" "$ROOT/experiments/seeds_single" 0;;
  C.empty)          prep; need_new;   run_lf  "C/empty"   "$BIN/fuzz_new" "$ROOT/experiments/seeds_empty" 0;;
  D.custom)         prep; need_new;   run_lf  "D/custom"  "$BIN/fuzz_new" "$SEEDS" 1;;
  D.official)       prep; [ -x "$BIN/fuzz_official" ] || die "fuzz_official missing"; run_lf "D/official" "$BIN/fuzz_official" "$SEEDS" 1;;
  build-old)        build_old;;
  old.curated)      prep; old_run curated "$SEEDS";;
  old.single)       prep; old_run single  "$ROOT/experiments/seeds_single";;
  old.empty)        prep; old_run empty   "$ROOT/experiments/seeds_empty";;
  old.table)        old_table;;
  cov)   cov "$@";;
  all)   build; exp_B; exp_A; exp_D; exp_C;;
  *) cat <<EOF
fuzz_lab.sh — libpng fuzzing experiments

  deps     check dependencies
  build    build all binaries (fuzz_new, fuzz_official, fuzz_afl, fuzz_cov)
  prep     prepare dict + seed corpora (curated / single / empty)

  whole experiment (runs all its conditions; each call adds a new run):
  A  B  C  D

  single condition (one run per call — use this for one-day-at-a-time):
  A.lf   A.afl
  B.nodict   B.dict
  C.curated   C.single   C.empty
  D.custom   D.official

  old version (v1.6.35) time-to-first-crash — 3 runs x 30 min cap by default:
  build-old                 build bin/fuzz_old from \$LIBOLD (default: libpng-old)
  old.curated  old.single  old.empty    run, then print the table
  old.table                 re-print the table (results/old/time_to_crash.md)

  cov <corpus_dir> <name>   llvm-cov coverage report for a corpus
  all      build, then B A D C

Every run auto-numbers run1, run2, run3... and NEVER overwrites an existing run.
Tunables:  TIME=<sec>  REPS=<n>   e.g.  TIME=86400 ./fuzz_lab.sh B.dict
Smoke test first:        TIME=120 ./fuzz_lab.sh B.dict
EOF
  ;;
esac
