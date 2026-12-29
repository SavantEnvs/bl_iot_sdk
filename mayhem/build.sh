#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# lwIP (components/network/lwip) is built on the host with NO_SYS=1 and a private lwipopts.h
# (mayhem/lwip), since the SDK's own build needs the RISC-V toolchain. Objects/binaries go to
# mayhem/out, which is gitignored (mayhem/.gitignore).
LWIP="$SRC/components/network/lwip/src"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"
INC="-I$SRC/mayhem/lwip -I$LWIP/include"
SRCS="$(ls $LWIP/core/*.c $LWIP/core/ipv4/*.c $LWIP/core/ipv6/*.c $LWIP/netif/ethernet.c \
  $LWIP/netif/ppp/*.c $LWIP/netif/ppp/polarssl/*.c \
  $LWIP/apps/http/httpd.c $LWIP/apps/http/fs.c $LWIP/apps/snmp/*.c $LWIP/apps/mdns/mdns.c \
  $LWIP/apps/lwiperf/lwiperf.c $LWIP/apps/sntp/sntp.c $LWIP/apps/netbiosns/netbiosns.c \
  $SRC/mayhem/lwip/sys_stub.c | grep -v -e ip4_napt.c -e ppp/pppol2tp.c -e ppp/pppoe.c -e snmp_threadsync -e snmp_netconn -e snmpv3_mbedtls)"

# build_lib <dir> <flags...>: compile every lwIP source into <dir>/liblwip.a
build_lib() {
  local d="$1"; shift
  mkdir -p "$d"
  local objs="" f o
  for f in $SRCS; do
    o="$d/$(echo "${f#$SRC/}" | tr '/' '_').o"
    objs="$objs $o"
    # eap.c (SDK copy) uses an undeclared `esp` in eap_request(); upstream's own code means &pcb->eap.
    local extra=""; case "$f" in */ppp/eap.c) extra='-Desp=(&pcb->eap)';; esac
    [ "$o" -nt "$f" ] || "$CC" "$@" $INC $extra -w -c "$f" -o "$o" &
    while [ "$(jobs -r | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n || true; done
  done
  wait
  rm -f "$d/liblwip.a"
  llvm-ar rcs "$d/liblwip.a" $objs
}

# 1) the sanitized library, then each harness twice (libFuzzer + standalone reproducer).
build_lib "$OUT/fuzz-obj" $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -x c++ -o "$OUT/lsan_off.o" 2>/dev/null || \
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -w $LIB_FUZZING_ENGINE $INC "$SRC/mayhem/lwip_ppp_fuzz.c" \
    "$OUT/fuzz-obj/liblwip.a" "$OUT/lsan_off.o" -o "$OUT/lwip_ppp_fuzz"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -w $INC "$STANDALONE_FUZZ_MAIN" "$SRC/mayhem/lwip_ppp_fuzz.c" \
    "$OUT/fuzz-obj/liblwip.a" "$OUT/lsan_off.o" -o "$OUT/lwip_ppp_fuzz-standalone"

# 2) the AFL target (upstream's engine): the library and driver go through afl-clang-fast, once.
(CC=afl-clang-fast; build_lib "$OUT/afl-obj" $SANITIZER_FLAGS $DEBUG_FLAGS -O1)
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -w $INC "$SRC/mayhem/lwip_fuzz.c" \
    "$OUT/afl-obj/liblwip.a" "$OUT/lsan_off.o" -o "$OUT/lwip_fuzz"

# mbedtls_lts: library compiled from source with fuzz flags (default config), parsers fuzzed directly.
MB="$SRC/components/security/mbedtls_lts/mbedtls"
mkdir -p "$OUT/mbed-obj"
for f in "$MB"/library/*.c; do
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -w -I"$MB/include" -c "$f" -o "$OUT/mbed-obj/$(basename "$f").o" &
  while [ "$(jobs -r | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n || true; done
done
wait
rm -f "$OUT/mbed-obj/libmbed.a"; llvm-ar rcs "$OUT/mbed-obj/libmbed.a" "$OUT"/mbed-obj/*.o
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -w -I"$MB/include" $LIB_FUZZING_ENGINE "$SRC/mayhem/mbedtls_x509_fuzz.c" \
    "$OUT/mbed-obj/libmbed.a" "$OUT/lsan_off.o" -o "$OUT/mbedtls_x509_fuzz"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -w -I"$MB/include" "$STANDALONE_FUZZ_MAIN" "$SRC/mayhem/mbedtls_x509_fuzz.c" \
    "$OUT/mbed-obj/libmbed.a" "$OUT/lsan_off.o" -o "$OUT/mbedtls_x509_fuzz-standalone"

# 3) the known-answer self-test with NORMAL flags (no sanitizers), run by mayhem/test.sh.
build_lib "$OUT/test-obj" -O1 -g0 $COVERAGE_FLAGS
"$CC" -O1 -w $COVERAGE_FLAGS $INC "$SRC/mayhem/lwip_selftest.c" "$OUT/test-obj/liblwip.a" -o "$OUT/lwip_selftest"
