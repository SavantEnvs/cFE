#!/usr/bin/env bash
# mayhem/build.sh — builds cFE (with OSAL + PSP from /opt/toolchains/deps) twice:
#   1. mayhem/build/fuzz: the whole core (ES/SB/EVS/TBL/TIME/FS/MSG + OSAL + PSP) with the
#      sanitizer + SanCov flags, then the in-process harnesses in mayhem/harness/ linked against it;
#   2. mayhem/build/ut: upstream's own unit tests with normal flags, which mayhem/test.sh runs.
# Offline and re-runnable: every input is in the checkout or under /opt/toolchains/deps.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export CC CXX

DEPS=/opt/toolchains/deps
OSAL=$DEPS/osal-0649c74/src
PSP=$DEPS/psp-a10f8e5/src
CFS=$DEPS/cfs-015aaa3/src
ELF2CFETBL=$DEPS/elf2cfetbl-bb01919/src
B=$SRC/mayhem/build
OUT=$SRC/mayhem/out

# A mission source tree as the cFS bundle lays it out: cfe, osal, psp and a <config>_defs dir.
# The mission config is the bundle's sample_defs with mayhem/fuzz_defs laid over it.
mission() {
  local m=$1
  mkdir -p "$m/fuzz_defs"
  ln -sfn "$SRC" "$m/cfe"; ln -sfn "$OSAL" "$m/osal"; ln -sfn "$PSP" "$m/psp"
  cp -a "$CFS/sample_defs/." "$m/fuzz_defs/"
  chmod -R u+w "$m/fuzz_defs"
  cp -a "$SRC/mayhem/fuzz_defs/." "$m/fuzz_defs/"
  mkdir -p "$m/tools"; cp -a "$SRC/mayhem/fuzz_tools/CMakeLists.txt" "$m/tools/"
  ln -sfn "$ELF2CFETBL" "$m/tools/elf2cfetbl"
}

# $1 = tree name, $2 = extra compile flags, $3 = make target, rest = cmake args
cfe_tree() {
  local name=$1 flags=$2 TGT=$3; shift 3
  mission "$B/$name-mission"
  CFE_EXTRA_FLAGS="$flags" cmake -S "$SRC" -B "$B/$name" \
    -DMISSION_SOURCE_DIR="$B/$name-mission" -DMISSIONCONFIG=fuzz -DSIMULATION=native \
    -DCFE_EDS_ENABLED=OFF -DCMAKE_BUILD_TYPE=debug "$@"
  CFE_EXTRA_FLAGS="$flags" make -C "$B/$name" -j"$MAYHEM_JOBS" "$TGT"
}

# cFE's dispatch tables call every command handler through one generic function-pointer type
# (e.g. cfe_tbl_dispatch.c); UBSan's -fsanitize=function aborts on the first command. Only that
# check is relaxed, and only when UBSan is on; ASan and the rest of UBSan stay halting.
UBSAN_RELAX=""
case "$SANITIZER_FLAGS" in *undefined*) UBSAN_RELAX="-fno-sanitize=function" ;; esac

# 1) the sanitized, coverage-instrumented core
cfe_tree fuzz "$SANITIZER_FLAGS $UBSAN_RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS" native_default_cpu1-all -DENABLE_UNIT_TESTS=FALSE

# 2) the harnesses: core-cpu1's own objects and libraries, with OSAL's BSP main() renamed so
#    libFuzzer's main() drives the process and the harness boots cFE through the renamed one.
D=$B/fuzz/native/default_cpu1
mkdir -p "$OUT"
objcopy --redefine-sym main=cfe_fuzz_bsp_main "$D/osal/libosal_bsp.a" "$B/libosal_bsp_fuzz.a"
# all of core-cpu1's objects but its (empty) static symbol table, which the harness defines
CORE_OBJS=$(find "$D/cpu1/CMakeFiles/core-cpu1.dir" -name '*.o' ! -name 'cfe_static_symbol_list.c.o' | sort)
WHOLE_LIBS="config es evs fs sb tbl time osal msg sbr resourceid"
LIBS="-Wl,--whole-archive"
for l in $WHOLE_LIBS; do LIBS="$LIBS $D/$l/lib$l.a"; done
LIBS="$LIBS $D/psp/libpsp-pc-linux.a -Wl,--no-whole-archive $B/libosal_bsp_fuzz.a"
LIBS="$LIBS $(find "$D/psp" -mindepth 2 -name 'lib*.a' | sort | tr '\n' ' ') -lpthread -ldl -lrt"
INCS=$(sed -n 's/^C_INCLUDES = //p' "$D/es/CMakeFiles/es.dir/flags.make")
DEFS=$(sed -n 's/^C_DEFINES = //p' "$D/es/CMakeFiles/es.dir/flags.make")
CFLAGS_H="$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -std=gnu99 -Wall $DEFS $INCS -I$SRC/modules/es/fsw/src -I$SRC/modules/fs/fsw/src"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

harness() {
  local name=$1; shift
  # shellcheck disable=SC2086
  $CC $CFLAGS_H "$@" -c "$SRC/mayhem/harness/cfe_fuzz.c" -o "$B/$name.o"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -rdynamic "$B/$name.o" "$B/lsan_off.o" $CORE_OBJS $LIBS -o "$OUT/$name"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -rdynamic "$B/$name.o" "$B/lsan_off.o" "$B/standalone_main.o" $CORE_OBJS $LIBS -o "$OUT/$name-standalone"
}

harness cfe_es_startup_script -DFUZZ_MODE_STARTUP
harness cfe_tbl_load -DFUZZ_MODE_TBL
# command targets: MsgIds from the module's msgids.h; excluded function codes in FUZZ_EXCLUDED_CC
#   ES: RESTART(2) exits the process; STOP_APP(5), RESTART_APP(6), RELOAD_APP(7) can kill FUZZ_APP
#   SB: DISABLE_ROUTE(5) can cut the housekeeping route the harness waits on
harness cfe_es_cmd -DFUZZ_MODE_CMD -DFUZZ_CMD_MID=CFE_ES_CMD_MID -DFUZZ_SEND_HK_MID=CFE_ES_SEND_HK_MID \
  -DFUZZ_HK_TLM_MID=CFE_ES_HK_TLM_MID '-DFUZZ_EXCLUDED_CC=2,5,6,7'
harness cfe_sb_cmd -DFUZZ_MODE_CMD -DFUZZ_CMD_MID=CFE_SB_CMD_MID -DFUZZ_SEND_HK_MID=CFE_SB_SEND_HK_MID \
  -DFUZZ_HK_TLM_MID=CFE_SB_HK_TLM_MID '-DFUZZ_EXCLUDED_CC=5'
harness cfe_evs_cmd -DFUZZ_MODE_CMD -DFUZZ_CMD_MID=CFE_EVS_CMD_MID -DFUZZ_SEND_HK_MID=CFE_EVS_SEND_HK_MID \
  -DFUZZ_HK_TLM_MID=CFE_EVS_HK_TLM_MID '-DFUZZ_EXCLUDED_CC=-1'
harness cfe_tbl_cmd -DFUZZ_MODE_CMD -DFUZZ_CMD_MID=CFE_TBL_CMD_MID -DFUZZ_SEND_HK_MID=CFE_TBL_SEND_HK_MID \
  -DFUZZ_HK_TLM_MID=CFE_TBL_HK_TLM_MID '-DFUZZ_EXCLUDED_CC=-1'
harness cfe_time_cmd -DFUZZ_MODE_CMD -DFUZZ_CMD_MID=CFE_TIME_CMD_MID -DFUZZ_SEND_HK_MID=CFE_TIME_SEND_HK_MID \
  -DFUZZ_HK_TLM_MID=CFE_TIME_HK_TLM_MID '-DFUZZ_EXCLUDED_CC=-1'
# "time at the tone" data from the time server on another CPU (CFE_TIME_ToneDataCmd)
harness cfe_time_tone_cmd -DFUZZ_MODE_CMD -DFUZZ_CMD_MID=CFE_TIME_DATA_CMD_MID -DFUZZ_SEND_HK_MID=CFE_TIME_SEND_HK_MID \
  -DFUZZ_HK_TLM_MID=CFE_TIME_HK_TLM_MID '-DFUZZ_EXCLUDED_CC=-1'

# 3) upstream's unit tests (ut_assert coverage tests of every core module), normal flags
cfe_tree ut "$COVERAGE_FLAGS" native_default_cpu1-all -DENABLE_UNIT_TESTS=TRUE
