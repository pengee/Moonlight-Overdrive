#!/bin/bash
# build.sh - the bench: transport shim smoke + bench player, all with zig cc.
#
#   ./tools/bench/build.sh          (from the repo root)
#
# Produces:
#   tools/shim/bench-smoke.exe   - shim against the real relay.py (needs relay + fake-sunshine up)
#   tools/bench/bench-player.exe - real pairing + video through the tunnel
#
# The bench builds moonlight-common-c WITHOUT its CMake (intentional): every src/*.c and the
# vendored ENet win32 side are compiled with `-include winshim.h`, so their BSD calls bind onto
# the tunnel shim, -DUSE_MBEDTLS selects the crypto backend (mbedTLS/PSA, prebuilt static libs),
# and Pairing.c's expat use links against the prebuilt libexpat.a. The shim (winshim.c) and
# mltunnel.c are compiled WITHOUT -include (winshim.c #undefs the rebinds itself; mltunnel must
# keep real winsock or it would recurse into the shim).
set -euo pipefail
cd "$(dirname "$0")/../.."

ZIG="${ZIG:-C:/Users/penge/AppData/Roaming/Python/Python312/site-packages/ziglang/zig.exe}"
CC=("$ZIG" cc)
OBJ=tools/bench/obj
mkdir -p "$OBJ" tools/shim tools/bench

MLC=thirdparty/moonlight-common-c
INC=(-I "$MLC/src" -I "$MLC/enet/include" -I "$MLC/nanors" -I "$MLC/nanors/deps/obl"
     -I tools/shim -I tools/mltunnel -I thirdparty/mbedtls/include -I build/expat)
DEF=(-DNDEBUG -DUSE_MBEDTLS -DXML_STATIC
     -DHAS_QOS_FLOWID=1 -DHAS_PQOS_FLOWID=1)
BASE=("${DEF[@]}" "${INC[@]}" -O2)

objects=()
compile() {                      # compile <out-name> <-include flag?> <src...>
    local out="$OBJ/$1.o"; shift
    local inc=()
    if [[ "${1:-}" == "-include" ]]; then inc=("-include" "$2"); shift 2; fi
    local log="$OBJ/last.log"
    if ! "${CC[@]}" "${BASE[@]}" "${inc[@]}" -c "$@" -o "$out" > "$log" 2>&1; then
        echo "COMPILE FAILED: $out" >&2
        cat "$log" >&2
        exit 1
    fi
    if [[ -s "$log" ]]; then echo "  CC $out (warnings)"; sed -n '1,15p' "$log"; else echo "  CC $out"; fi
    objects+=("$out")
}

echo "[build] moonlight-common-c (+ winshim rebinds)"
for f in "$MLC"/src/*.c; do
    name="mlc_$(basename "$f" .c)"
    compile "$name" -include winshim.h "$f"
done

echo "[build] vendored ENet (win32 path only) (+ winshim rebinds)"
for f in callbacks compress host list packet peer protocol win32; do
    compile "enet_$f" -include winshim.h "$MLC/enet/$f.c"
done

echo "[build] nanors (FEC), shim, tunnel"
compile nanors_rs        "$MLC/nanors/rs.c"
compile obl_common       "$MLC/nanors/deps/obl/oblas_common.c"
compile obl_lite         "$MLC/nanors/deps/obl/oblas_lite.c"
compile winshim          tools/shim/winshim.c
compile mltunnel         tools/mltunnel/mltunnel.c

echo "[build] bench-player + gen-cert"
compile gen_cert         tools/bench/gen-cert.c
compile bench_player     tools/bench/bench-player.c

echo "[link] bench-player.exe"
# The prebuilt expat/mbedTLS archives (PoC-1a) are UBSan-instrumented; zig supplies the runtime
# (recover mode: print a warning and keep going - the bench must survive benign instrumentation hits).
"${CC[@]}" -O2 -fsanitize=undefined -o tools/bench/bench-player.exe "${objects[@]}" \
    build/expat/libexpat.a \
    build/mbedtls/library/libmbedtls.a build/mbedtls/library/libmbedx509.a build/mbedtls/library/libmbedcrypto.a \
    -lws2_32 -lcrypt32 -lbcrypt -lwinmm

echo "[build] bench-smoke.exe"
"${CC[@]}" -O2 -DNDEBUG -I tools/shim -I tools/mltunnel \
    tools/shim/bench-smoke.c tools/shim/winshim.c tools/mltunnel/mltunnel.c \
    -lws2_32 -o tools/shim/bench-smoke.exe

echo "[done] tools/bench/bench-player.exe + tools/shim/bench-smoke.exe"
