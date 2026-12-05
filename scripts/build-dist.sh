#!/usr/bin/env bash
# Build the Windows release binaries (MinGW cross-compile) and place them in dist/.
# Also verifies that every exe imports only Windows system DLLs (static CRT, no MinGW runtime DLLs).
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET=x86_64-pc-windows-gnu
BINS=(kraxwire kraxwire-service kraxctl)

cargo build --release --target "$TARGET" "${BINS[@]/#/--bin=}"

TARGET_DIR=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
OUT="$TARGET_DIR/$TARGET/release"
mkdir -p dist
for b in "${BINS[@]}"; do
    cp "$OUT/$b.exe" dist/
done
# Scripts and docs that ship next to the binaries (added as they exist).
for f in scripts/dist/*; do
    [ -e "$f" ] && cp "$f" dist/
done

# Allowed imports: Windows system DLLs and API sets.
ALLOWED='^(kernel32|user32|gdi32|advapi32|shell32|ole32|oleaut32|ws2_32|bcrypt|bcryptprimitives|ntdll|userenv|secur32|crypt32|wintrust|iphlpapi|fwpuclnt|tdh|setupapi|comctl32|comdlg32|dwmapi|imm32|uxtheme|opengl32|d3d12|dxgi|d3dcompiler_47|dcomp|propsys|shlwapi|version|winmm|hid|cfgmgr32|powrprof|api-ms-win-.*|ext-ms-win-.*|msvcrt|ucrtbase|windows\.networking.*|combase|runtimeobject|wevtapi|netapi32|rpcrt4|synchronization|dbghelp|msimg32|usp10|uiautomationcore|winhttp|wtsapi32)\.dll$'
status=0
for b in "${BINS[@]}"; do
    dlls=$(x86_64-w64-mingw32-objdump -p "dist/$b.exe" | awk '/DLL Name:/ {print tolower($3)}' | sort -u)
    echo "== $b.exe imports: $(echo $dlls | tr '\n' ' ')"
    for d in $dlls; do
        if ! [[ "$d" =~ $ALLOWED ]]; then
            echo "   !! non-system import: $d"
            status=1
        fi
    done
done
ls -la dist/
exit $status
