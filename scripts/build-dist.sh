#!/usr/bin/env bash
# Build the Windows release (MinGW cross-compile, static CRT) and fill dist/:
#   kraxwire.exe, kraxwire-service.exe, kraxctl.exe, kraxwire-update.exe, README.md, TESTING.md
#   and SHA256SUMS. scripts/release.sh then adds Kraxwire-<ver>-setup.exe and -portable.zip.
# Every exe is checked to import only Windows system DLLs (no MinGW runtime DLLs).
#
#   scripts/build-dist.sh           incremental release build
#   scripts/build-dist.sh --clean   clean the release target first (what M11/CI publishes)
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET=x86_64-pc-windows-gnu
BINS=(kraxwire kraxwire-service kraxctl kraxwire-update)

if [ "${1:-}" = "--clean" ]; then
    cargo clean --release --target "$TARGET"
fi
cargo build --release --locked --target "$TARGET" "${BINS[@]/#/--bin=}"

TARGET_DIR=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
OUT="$TARGET_DIR/$TARGET/release"

# dist/ holds exactly the release files (no stale or test artifacts).
mkdir -p dist
find dist -mindepth 1 -delete
for b in "${BINS[@]}"; do
    cp "$OUT/$b.exe" dist/
done
cp scripts/dist/README.md scripts/dist/TESTING.md dist/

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

# Embedded application manifests must be well-formed XML: Windows refuses to start an exe with a
# broken one ("side-by-side configuration is incorrect"), and Wine does not check it.
python3 - "${BINS[@]/#/dist/}" <<'PY' || status=1
import sys, xml.dom.minidom
import pefile
for name in sys.argv[1:]:
    pe = pefile.PE(name + ".exe", fast_load=False)
    found = False
    for typ in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None).entries if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") else []:
        if typ.id != 24:
            continue
        for res in typ.directory.entries:
            for lang in res.directory.entries:
                data = pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size)
                found = True
                try:
                    xml.dom.minidom.parseString(data)
                except Exception as e:
                    print(f"   !! {name}.exe: embedded manifest is not well-formed XML: {e}")
                    sys.exit(1)
    print(f"== {name}.exe manifest: {'well-formed' if found else 'none'}")
PY

(cd dist && sha256sum -- *.exe README.md TESTING.md > SHA256SUMS)
ls -la dist/
cat dist/SHA256SUMS
exit $status
