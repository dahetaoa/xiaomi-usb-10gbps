#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
MOD_DIR="$ROOT_DIR/module"
SRC_DIR="$ROOT_DIR/src"
DIST_DIR="$ROOT_DIR/dist"

VERSION="${1:-$(awk -F= '$1 == "version" { print $2; exit }' "$MOD_DIR/module.prop" | tr -d '\r')}"
[ -n "$VERSION" ] || { echo "Failed to read version from module.prop" >&2; exit 1; }

# 1. Validate shell syntax and line endings
SHELL_CHECK="sh"
if command -v busybox >/dev/null 2>&1; then
    SHELL_CHECK="busybox sh"
fi

for f in "$MOD_DIR"/*.sh "$MOD_DIR/META-INF/com/google/android/update-binary"; do
    $SHELL_CHECK -n "$f"
    if grep -q $'\r' "$f"; then
        echo "CRLF detected in $f" >&2
        exit 1
    fi
done

# 2. Optionally regenerate template blob if cross-LLVM tools are available
can_regen_template() {
    python3 - "$SRC_DIR/build_template.py" <<'PY' >/dev/null 2>&1
import importlib.util, subprocess, sys, tempfile
spec = importlib.util.spec_from_file_location("bt", sys.argv[1])
bt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bt)
clang = bt.find_tool("clang", "CLANG")
bt.find_tool("ld.lld", "LD_LLD")
bt.find_tool("llvm-objdump", "LLVM_OBJDUMP")
with tempfile.TemporaryDirectory() as td:
    c = f"{td}/t.c"
    o = f"{td}/t.o"
    open(c, "w").write("int f(void){return 0;}\n")
    r = subprocess.run(
        [clang, "-target", "aarch64-linux-gnu", "-fsanitize=kcfi", "-c", c, "-o", o],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    sys.exit(r.returncode)
PY
}

if can_regen_template; then
    echo "Regenerating src/usb_10g_template_blob.h..."
    python3 "$SRC_DIR/build_template.py"
else
    echo "Cross-LLVM tools unavailable; using checked-in src/usb_10g_template_blob.h"
fi

# 3. Compile static ARM64 usb_10g_ko_synth into a temporary staging directory
STAGE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/xiaomi-usb-10gbps-stage.XXXXXX")
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -R "$MOD_DIR"/. "$STAGE_DIR"/
rm -rf "$STAGE_DIR/bin"
find "$STAGE_DIR" -name '.DS_Store' -delete
mkdir -p "$STAGE_DIR/bin"

OUT_BIN="$STAGE_DIR/bin/usb_10g_ko_synth"
CFLAGS=(-O2 -Wall -Wextra -Werror -static -s)

if command -v zig >/dev/null 2>&1; then
    echo "Compiling usb_10g_ko_synth with zig cc (aarch64-linux-musl)..."
    zig cc -target aarch64-linux-musl "${CFLAGS[@]}" "$SRC_DIR/usb_10g_ko_synth.c" -o "$OUT_BIN"
elif command -v aarch64-linux-musl-gcc >/dev/null 2>&1; then
    echo "Compiling usb_10g_ko_synth with aarch64-linux-musl-gcc..."
    aarch64-linux-musl-gcc "${CFLAGS[@]}" "$SRC_DIR/usb_10g_ko_synth.c" -o "$OUT_BIN"
elif command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
    echo "Compiling usb_10g_ko_synth with aarch64-linux-gnu-gcc..."
    aarch64-linux-gnu-gcc "${CFLAGS[@]}" "$SRC_DIR/usb_10g_ko_synth.c" -o "$OUT_BIN"
else
    echo "Error: requires zig, aarch64-linux-musl-gcc, or aarch64-linux-gnu-gcc" >&2
    exit 1
fi
chmod 0755 "$OUT_BIN"

# 4. Assemble reproducible module zip and relative SHA-256 checksum
mkdir -p "$DIST_DIR"
ZIP_NAME="xiaomi-usb-10gbps-${VERSION}.zip"
OUT_ZIP="$DIST_DIR/$ZIP_NAME"

python3 - "$STAGE_DIR" "$OUT_ZIP" <<'PY'
import os, sys, zipfile

src_dir, out_zip = sys.argv[1], sys.argv[2]
exec_files = {
    "action.sh",
    "common.sh",
    "customize.sh",
    "post-fs-data.sh",
    "service.sh",
    "uninstall.sh",
    "bin/usb_10g_ko_synth",
    "META-INF/com/google/android/update-binary",
}

with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        files.sort()
        for fn in files:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src_dir).replace(os.sep, "/")
            zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = (0o100755 if rel in exec_files else 0o100644) << 16
            with open(full, "rb") as f:
                zf.writestr(zi, f.read())
PY

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$DIST_DIR" && sha256sum "$ZIP_NAME" | tee "${ZIP_NAME}.sha256")
else
    (cd "$DIST_DIR" && shasum -a 256 "$ZIP_NAME" | tee "${ZIP_NAME}.sha256")
fi
