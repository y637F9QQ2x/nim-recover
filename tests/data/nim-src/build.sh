#!/bin/bash
# Build the nim-recover fixture binaries with real Nim compilers.
# Usage: build.sh <toolchain root containing nim-<version>/> <output dir>
# Needs gcc/g++ (with -m32 multilib for the i386 builds) and x86_64-w64-mingw32-gcc.
set -u
if [ $# -ne 2 ]; then
  echo "usage: $0 <toolchain root containing nim-<version>/> <output dir>" >&2
  exit 2
fi
TC=$1
OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$OUT/src" && mkdir -p "$OUT/src" "$OUT/bin"
cp -r "$HERE/proj" "$HERE/nimble" "$OUT/src/"
SRC=$OUT/src/proj
PKGS2=$OUT/src/nimble/pkgs2

build() {
  local name=$1 ver=$2 mm=$3 backend=$4 target=$5; shift 5
  local nim=$TC/nim-$ver/bin/nim
  local mmflag tflags=()
  case $ver in 1.*) mmflag="--gc:$mm" ;; *) mmflag="--mm:$mm" ;; esac
  case $target in
    linux64) ;;
    linux32) tflags=(--cpu:i386 --passC:-m32 --passL:-m32 --passC:-idirafter/usr/include/x86_64-linux-gnu) ;;
    win64) tflags=(-d:mingw --cpu:amd64) ;;
  esac
  local cache=$OUT/cache/$name
  local release=-d:release
  case $name in *-debug) release=--stackTrace:on ;; esac  # a debug build keeps stack traces and line info
  rm -rf "$cache"
  if "$nim" "$backend" --hints:off --warnings:off $release $mmflag "${tflags[@]}" \
      --nimblePath:"$PKGS2" --nimcache:"$cache" --out:"$OUT/bin/$name" "$@" "$SRC/main.nim" \
      > "$OUT/cache/$name.log" 2>&1; then
    echo "ok   $name"
  else
    echo "FAIL $name (see $OUT/cache/$name.log)"; tail -5 "$OUT/cache/$name.log"
  fi
}
mkdir -p "$OUT/cache"
build nim1.6.20-refc-c-linux64          1.6.20 refc c   linux64
build nim1.6.20-refc-c-linux64-debug    1.6.20 refc c   linux64
build nim1.6.20-orc-c-linux64           1.6.20 orc  c   linux64
build nim1.6.20-arc-c-linux64           1.6.20 arc  c   linux64
build nim1.6.20-refc-cpp-linux64        1.6.20 refc cpp linux64
build nim1.6.20-orc-cpp-linux64         1.6.20 orc  cpp linux64
build nim1.6.20-orc-c-linux64-native    1.6.20 orc  c   linux64 --debugger:native
build nim1.6.20-refc-c-linux32          1.6.20 refc c   linux32
build nim1.6.20-orc-c-win64             1.6.20 orc  c   win64
build nim1.6.20-refc-c-win64            1.6.20 refc c   win64
build nim2.0.16-orc-c-linux64           2.0.16 orc  c   linux64
build nim2.0.16-refc-c-linux64          2.0.16 refc c   linux64
build nim2.0.16-orc-cpp-linux64         2.0.16 orc  cpp linux64
build nim2.0.16-orc-c-linux64-native    2.0.16 orc  c   linux64 --debugger:native
build nim2.2.10-orc-c-linux64           2.2.10 orc  c   linux64
build nim2.2.10-orc-c-linux64-debug     2.2.10 orc  c   linux64
build nim2.2.10-refc-c-linux64          2.2.10 refc c   linux64
build nim2.2.10-orc-cpp-linux64         2.2.10 orc  cpp linux64
build nim2.2.10-refc-cpp-linux64        2.2.10 refc cpp linux64
build nim2.2.10-orc-c-linux64-typenames 2.2.10 orc  c   linux64 -d:nimTypeNames
build nim2.2.10-orc-c-linux64-itanium   2.2.10 orc  c   linux64 --debugger:native --mangle:cpp
build nim2.2.10-orc-c-linux32           2.2.10 orc  c   linux32
build nim2.2.10-orc-c-win64             2.2.10 orc  c   win64
build nim2.4.2-orc-c-linux64            2.4.2  orc  c   linux64
build nim2.4.2-refc-c-linux64           2.4.2  refc c   linux64
build nim2.4.2-orc-cpp-linux64          2.4.2  orc  cpp linux64
# -d:nimsso (string version 3) does not build with the 2.4.2 release C backend
build nim2.4.2-refc-c-linux32           2.4.2  refc c   linux32
build nim2.4.2-orc-c-win64              2.4.2  orc  c   win64
ls -la "$OUT/bin"
