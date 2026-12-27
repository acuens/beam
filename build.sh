#!/usr/bin/env bash
# Builds, tests and audits acuens/beam. Linux, macOS, Windows (MSYS2 or Git Bash).
#
#   ./build.sh              wasm, cli, test, audit
#   ./build.sh wasm         build/beam_crypto.wasm (clang --target=wasm32 -nostdlib), then
#                           build/web_assets.inc (tools/pack_web.py: web/ + the WASM module)
#   ./build.sh cli          build/beam (build/beam.exe on Windows): one hardened, stripped file
#                           with the web page inside; packs web/ first, building the WASM if missing
#   ./build.sh test         C unit tests, then test/e2e_test.py: native and WASM outputs against
#                           the Python reference, QR decoding, and a real beam on the loopback
#   ./build.sh audit [PART] hard gates; PART: wasm, cli, web, privacy or all (default)
#   ./build.sh browser      headless Chrome against a real beam (test/browser_check.mjs)
#
# Environment (all optional):
#   CC        native C compiler. Default: cc (gcc on Windows)
#   WASM_CC   clang with the wasm32 target and wasm-ld. Default: clang
#   PYTHON    Python 3.8+. Default: .venv's python, then python3, then python
#   JS        JavaScript runtime for the WASM checks. Default: bun, then node
#   REQUIRE_JS=1  fail when no JavaScript runtime is found
#   CHROME    Chrome or Chromium for `browser`. Default: the usual install paths
#   VERSION   version string of the CLI. Default: BEAM_VERSION in src/net/server.h
#   BIG_MIB   also download a file of this many MiB in the e2e test (memory check). Default: 0
#   AUDIT_IDENTITY=0  audit privacy without checking commit authors
#   SANITIZE=1  test only, Linux and macOS: the unit tests and the program built with
#             AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer (any finding
#             stops the run), unstripped; never for a release (audit cli refuses it)
set -euo pipefail
cd "$(dirname "$0")"

VERSION=${VERSION:-}
WASM_MAX=14336     # bytes
CLI_MAX=204800     # bytes (200 KB)
MACOS_MIN=12.0     # oldest macOS the CLI runs on, whatever SDK builds it
GLIBC_MAX=2.34     # newest glibc symbol version the Linux program may need
WASM_MEM=5242880   # 80 pages, fixed: initial = maximum
WASM_EXPORTS="beam_wasm_io beam_wasm_io_cap beam_wasm_key beam_wasm_init beam_wasm_auth beam_wasm_seal_chunk beam_wasm_open_chunk beam_wasm_seal_msg beam_wasm_open_msg beam_wasm_wipe beam_wasm_selftest"
CORE_SRC=(src/core/beam_crypto.c src/core/beam_name.c src/core/beam_qr.c src/core/beam_selftest.c)
PLAT_SRC=(src/net/plat_posix.c src/net/plat_win.c)
NET_SRC=(src/net/server.c src/net/gunzip.c "${PLAT_SRC[@]}")
WIN_LIBS=(-lws2_32 -liphlpapi -lbcrypt -lshell32 -luser32)
SAN_FLAGS=(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g)

die() { echo "build.sh: $*" >&2; exit 1; }

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) OS=windows EXE=.exe ;;
    Darwin) OS=macos EXE='' ;;
    Linux) OS=linux EXE='' ;;
    *) die "unsupported system $(uname -s)" ;;
esac
CLI_OUT=build/beam$EXE
SANITIZE=${SANITIZE:-0}
[ "$SANITIZE" = 0 ] || [ "$OS" != windows ] || die "SANITIZE=1: Linux and macOS only"

find_python() {
    local c
    for c in "${PYTHON:-}" .venv/bin/python .venv/Scripts/python.exe python3 python; do
        [ -n "$c" ] || continue
        # A python on PATH can be a stub that does not start: run it.
        if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

find_js() {
    local c
    for c in "${JS:-}" bun node; do
        [ -n "$c" ] || continue
        if command -v "$c" >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

pack_web() {
    local py
    py=$(find_python) || die "needs Python 3.8+ to pack web/ (set PYTHON)"
    "$py" -I tools/pack_web.py
}

build_wasm() {
    local cc=${WASM_CC:-clang} ex=() f
    for f in $WASM_EXPORTS; do ex+=("-Wl,--export=$f"); done
    mkdir -p build
    # -mcpu=mvp: only WebAssembly 1.0 instructions, for the oldest phone browsers.
    # -ffreestanding -nostdlib: no libc, no WASI, no imports. Stack first, so an overflow traps.
    "$cc" --target=wasm32 -mcpu=mvp -std=c99 -nostdlib -ffreestanding -Oz -flto -Wall -Wextra -Werror \
        -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all -Wl,--export-memory \
        "-Wl,--initial-memory=$WASM_MEM" "-Wl,--max-memory=$WASM_MEM" -Wl,--stack-first -Wl,-z,stack-size=65536 \
        "${ex[@]}" -o build/beam_crypto.wasm src/wasm_api.c "${CORE_SRC[@]}" ||
        die "wasm: needs clang with the wasm32 target and wasm-ld (lld), or set WASM_CC"
    echo "wasm: build/beam_crypto.wasm $(wc -c < build/beam_crypto.wasm | tr -d ' ') bytes"
    pack_web
}

build_cli() {
    # -fno-unroll-loops: GCC's own -O2 choice; Clang unrolls at -O2, and its program came out
    # about 15 KB larger for nothing a LAN transfer notices (200 KB on Windows, CLI_MAX 204800)
    local cc flags=(-std=c99 -O2 -fno-unroll-loops -Wall -Wextra -Werror -Ibuild) libs=()
    [ -z "$VERSION" ] || flags+=("-DBEAM_VERSION=\"$VERSION\"")
    mkdir -p build
    if [ ! -f build/beam_crypto.wasm ]; then build_wasm; else pack_web; fi
    case $OS in
        linux)
            cc=${CC:-cc}
            if [ "$SANITIZE" != 0 ]; then
                flags+=("${SAN_FLAGS[@]}" -U_FORTIFY_SOURCE -pthread)
            else
                # -U first: Ubuntu's gcc already defines _FORTIFY_SOURCE=3, and redefining it warns.
                flags+=(-fPIE -pie -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
                    "-Wl,-z,relro" "-Wl,-z,now" -s -pthread)
            fi ;;
        macos)
            cc=${CC:-cc}
            # Without a deployment target the binary is marked for the SDK's macOS and refuses
            # to start on older systems.
            flags+=("-mmacosx-version-min=$MACOS_MIN" -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -pthread)
            [ "$SANITIZE" = 0 ] || flags+=("${SAN_FLAGS[@]}") ;;
        windows)
            cc=${CC:-gcc}
            "$cc" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu' ||
                die "cli: on Windows, CC must be a MinGW-w64 gcc or clang (got $("$cc" -dumpmachine 2>&1))"
            # Static runtime: no libgcc_s / libwinpthread DLLs (Win32 threads, not pthreads).
            # No -fstack-protector: MinGW's libssp would import ADVAPI32. ASLR and DEP via PE flags.
            flags+=(-static -s "-Wl,--dynamicbase" "-Wl,--nxcompat" "-Wl,--high-entropy-va")
            libs+=("${WIN_LIBS[@]}") ;;
    esac
    # libs is empty except on Windows; macOS's /bin/bash 3.2 calls "${libs[@]}" of an empty
    # array unbound under set -u, hence the ${...+...} form (Bash 3.2 to 5.x).
    "$cc" "${flags[@]}" -o "$CLI_OUT" src/cli.c "${NET_SRC[@]}" "${CORE_SRC[@]}" "${libs[@]+"${libs[@]}"}"
    if [ "$OS" = macos ] && [ "$SANITIZE" = 0 ]; then
        strip "$CLI_OUT"
        # strip invalidates the linker's ad-hoc signature, and Apple silicon kills an arm64
        # binary whose signature is invalid: sign it again (ad hoc).
        codesign --force --sign - "$CLI_OUT"
    fi
    echo "cli: $CLI_OUT $(wc -c < "$CLI_OUT" | tr -d ' ') bytes ($("$CLI_OUT" --version))"
}

run_tests() {
    local cc=${CC:-cc} py js args=() tflags=(-std=c99 -O2 -Wall -Wextra -Werror) plat=(-pthread)
    if [ "$OS" = windows ]; then
        cc=${CC:-gcc}
        plat=("${WIN_LIBS[@]}")
    fi
    if [ "$SANITIZE" != 0 ]; then
        tflags+=("${SAN_FLAGS[@]}")
        # LeakSanitizer runs with ASan on Linux (Apple's ASan has no leak detection)
        if [ "$OS" = linux ]; then export ASAN_OPTIONS=${ASAN_OPTIONS:-halt_on_error=1:detect_leaks=1}
        else export ASAN_OPTIONS=${ASAN_OPTIONS:-halt_on_error=1}; fi
        export UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}
    fi
    mkdir -p build
    py=$(find_python) || die "test: needs Python 3.8+ (set PYTHON)"
    # the unit tests take the platform layer too, for plat_ensure_dir and plat_file_kind
    "$cc" "${tflags[@]}" -o "build/test_core$EXE" test/test_core.c "${CORE_SRC[@]}" "${PLAT_SRC[@]}" "${plat[@]}"
    "./build/test_core$EXE"
    "$cc" "${tflags[@]}" -o "build/gunzip_check$EXE" test/gunzip_check.c src/net/gunzip.c
    build_cli # never test a stale binary
    args=(--kat "build/test_core$EXE" --gunzip "build/gunzip_check$EXE" --cli "$CLI_OUT" --wasm build/beam_crypto.wasm
        --big-mib "${BIG_MIB:-0}")
    if js=$(find_js); then args+=(--js "$js"); fi
    if [ "${REQUIRE_JS:-0}" = 1 ]; then args+=(--require-js); fi
    if [ "$SANITIZE" != 0 ]; then args+=(--sanitized); fi
    "$py" -I test/e2e_test.py "${args[@]}"
}

# Prints the libraries the CLI links and checks them against the allow-list.
audit_cli() {
    local size libs bad
    [ -x "$CLI_OUT" ] || die "audit cli: no $CLI_OUT (./build.sh cli)"
    [ "$SANITIZE" = 0 ] || die "audit cli: not for a SANITIZE=1 build"
    size=$(wc -c < "$CLI_OUT" | tr -d ' ')
    [ "$size" -lt "$CLI_MAX" ] || die "audit cli: $CLI_OUT is $size bytes, limit $CLI_MAX"
    case $OS in
        linux)
            # Each readelf output is read whole before it is searched: no `| grep -q` under
            # pipefail, and -W, as readelf otherwise truncates long symbol names.
            local re=readelf hdr dyn seg syms stack glibc
            command -v readelf >/dev/null 2>&1 || re=llvm-readelf
            hdr=$("$re" -hW "$CLI_OUT")
            dyn=$("$re" -dW "$CLI_OUT")
            seg=$("$re" -lW "$CLI_OUT")
            syms=$("$re" --dyn-syms -W "$CLI_OUT")
            libs=$(sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' <<<"$dyn")
            bad=$(grep -v -x -E 'libc\.so\.6' <<<"$libs" || true)
            [ -z "$bad" ] || die "audit cli: links $bad (allowed: libc.so.6)"
            if ! grep -q 'Type: *DYN' <<<"$hdr" || ! grep -q 'FLAGS_1.*PIE' <<<"$dyn"; then die "audit cli: not a PIE"; fi
            grep -q GNU_RELRO <<<"$seg" || die "audit cli: no RELRO"
            stack=$(grep GNU_STACK <<<"$seg" || true)
            if [ -z "$stack" ] || [[ $stack == *RWE* ]]; then die "audit cli: executable or unmarked stack"; fi
            grep -q 'BIND_NOW\|FLAGS_1.*NOW' <<<"$dyn" || die "audit cli: no BIND_NOW"
            grep -q '__stack_chk_fail' <<<"$syms" || die "audit cli: no stack protector"
            glibc=$(grep -o 'GLIBC_[0-9][0-9.]*' <<<"$syms" | sed 's/GLIBC_//' | sort -u -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
            # The README promises glibc 2.34 (the first with pthread in libc.so.6).
            [ "$(printf '%s\n%s\n' "$glibc" "$GLIBC_MAX" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$GLIBC_MAX" ] ||
                die "audit cli: needs GLIBC_$glibc, newer than GLIBC_$GLIBC_MAX"
            glibc=GLIBC_$glibc
            echo "  readelf -d NEEDED: $(tr '\n' ' ' <<<"$libs"); PIE, RELRO, BIND_NOW, GNU_STACK RW, stack protector; newest symbol version ${glibc:-none}" ;;
        macos)
            local lc arch minos sdk
            libs=$(otool -L "$CLI_OUT" | tail -n +2 | awk '{print $1}')
            bad=$(grep -v -x -E '/usr/lib/libSystem\.B\.dylib' <<<"$libs" || true)
            [ -z "$bad" ] || die "audit cli: links $bad (allowed: /usr/lib/libSystem.B.dylib)"
            lc=$(otool -l "$CLI_OUT")
            minos=$(awk '$1 == "minos" { print $2; exit }' <<<"$lc")
            sdk=$(awk '$1 == "sdk" { print $2; exit }' <<<"$lc")
            [ "$minos" = "$MACOS_MIN" ] || die "audit cli: deployment target is macOS ${minos:-unknown}, want $MACOS_MIN"
            codesign --verify --strict "$CLI_OUT" || die "audit cli: invalid code signature (Apple silicon would kill it)"
            arch=$(lipo -archs "$CLI_OUT" 2>/dev/null || echo unknown)
            echo "  otool -L: $(tr '\n' ' ' <<<"$libs"); arch $arch; minos $minos (sdk ${sdk:-unknown}); ad-hoc signature valid" ;;
        windows)
            local od=objdump pe
            command -v objdump >/dev/null 2>&1 || od=llvm-objdump
            pe=$("$od" -p "$CLI_OUT" | tr -d '\r')
            libs=$(sed -n 's/^[[:space:]]*DLL Name: \(.*\)$/\1/p' <<<"$pe")
            [ -n "$libs" ] || die "audit cli: could not read the import table of $CLI_OUT"
            bad=$(grep -v -i -x -E 'kernel32\.dll|ws2_32\.dll|iphlpapi\.dll|bcrypt\.dll|shell32\.dll|user32\.dll|msvcrt\.dll|ucrtbase\.dll|api-ms-win-crt-[a-z0-9-]+\.dll' <<<"$libs" || true)
            [ -z "$bad" ] || die "audit cli: imports $(tr '\n' ' ' <<<"$bad")(allowed: system DLLs only)"
            if grep -i -E 'libgcc|libwinpthread|libstdc\+\+' <<<"$libs"; then die "audit cli: MinGW runtime DLL"; fi
            grep -q 'DllCharacteristics.*' <<<"$pe" || die "audit cli: no DllCharacteristics"
            grep -q 'HIGH_ENTROPY_VA' <<<"$pe" && grep -q 'DYNAMIC_BASE' <<<"$pe" && grep -q 'NX_COMPAT' <<<"$pe" ||
                die "audit cli: missing ASLR (DYNAMIC_BASE, HIGH_ENTROPY_VA) or DEP (NX_COMPAT)"
            echo "  objdump -p DLL Name: $(tr '\n' ' ' <<<"$libs"); DYNAMIC_BASE, HIGH_ENTROPY_VA, NX_COMPAT" ;;
    esac
    "$CLI_OUT" --selftest >/dev/null || die "audit cli: --selftest failed"
    echo "audit cli: $CLI_OUT $size bytes (< $CLI_MAX), system libraries only, --selftest PASS"
}

audit_wasm() {
    local py js out
    [ -f build/beam_crypto.wasm ] || die "audit wasm: no build/beam_crypto.wasm (./build.sh wasm)"
    py=$(find_python) || die "audit: needs Python 3.8+"
    "$py" -I test/audit.py --wasm build/beam_crypto.wasm
    js=$(find_js) || die "audit wasm: needs bun or node to run beam_wasm_selftest() in a real engine"
    out=$("$js" test/wasm_check.mjs build/beam_crypto.wasm) || die "audit wasm: failed in $js"
    echo "audit wasm: beam_wasm_selftest() PASS and $(LC_ALL=C grep -o '"checks":[0-9]*' <<<"$out" | head -n 1 | cut -d: -f2) engine checks in $js"
}

audit_web() {
    local py
    py=$(find_python) || die "audit: needs Python 3.8+"
    "$py" -I test/audit.py --web web --workflows .github/workflows
}

audit_privacy() {
    local py
    py=$(find_python) || die "audit: needs Python 3.8+"
    if [ "${AUDIT_IDENTITY:-1}" = 0 ]; then
        "$py" -I test/audit.py --privacy . --any-author
    else
        "$py" -I test/audit.py --privacy .
    fi
}

audit() {
    case ${1:-all} in
        wasm) audit_wasm ;;
        cli) audit_cli ;;
        web) audit_web ;;
        privacy) audit_privacy ;;
        all) audit_wasm; audit_cli; audit_web; audit_privacy; echo "audit: all gates PASS" ;;
        *) die "audit: unknown part $1 (wasm, cli, web, privacy, all)" ;;
    esac
}

browser() {
    local js chrome=${CHROME:-} c
    js=$(find_js) || die "browser: needs bun or node"
    if [ -z "$chrome" ]; then
        for c in "/c/Program Files/Google/Chrome/Application/chrome.exe" "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
            google-chrome google-chrome-stable chromium chromium-browser; do
            if [ -x "$c" ] || command -v "$c" >/dev/null 2>&1; then chrome=$c; break; fi
        done
    fi
    [ -n "$chrome" ] || die "browser: no Chrome or Chromium found (set CHROME)"
    [ -x "$CLI_OUT" ] || build_cli
    "$js" test/browser_check.mjs "$CLI_OUT" "$chrome"
}

case ${1:-all} in
    wasm) build_wasm ;;
    cli) build_cli ;;
    test) run_tests ;;
    audit) audit "${2:-all}" ;;
    browser) browser ;;
    all) build_wasm; build_cli; run_tests; audit all ;;
    *) die "unknown command $1 (wasm, cli, test, audit, browser)" ;;
esac
