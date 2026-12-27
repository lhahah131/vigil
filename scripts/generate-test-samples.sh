#!/usr/bin/env bash
set -euo pipefail

# Generate small local DFIR test samples in tests/samples/ (no sudo required).
# Usage: bash scripts/generate-test-samples.sh

OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/tests/samples"
mkdir -p "$OUT_DIR"

echo "Generating samples in: $OUT_DIR"

# 1. PDF sample (for pdftotext)
python3 - "$OUT_DIR/sample.pdf" <<'PY'
import sys
text = b"BT /F1 18 Tf 72 720 Td (VIGIL{pdf_text_extraction_ok}) Tj ET"
objs = [
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
    f"4 0 obj\n<< /Length {len(text)} >>\nstream\n".encode() + text + b"\nendstream\nendobj\n",
    b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
]
buf = bytearray(b"%PDF-1.4\n")
offsets = [0]
for obj in objs:
    offsets.append(len(buf))
    buf.extend(obj)
xref_pos = len(buf)
buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
for off in offsets[1:]:
    buf.extend(f"{off:010d} 00000 n \n".encode())
buf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode())
open(sys.argv[1], "wb").write(buf)
PY
echo "  [OK] sample.pdf"

# 2. Disk image sample (ext2, for fls/icat — no sudo mount needed)
DISK_TMP="$(mktemp -d)"
printf 'VIGIL{disk_fls_icat_ok}\n' > "$DISK_TMP/secret_flag.txt"
printf 'benign note\n' > "$DISK_TMP/readme.txt"
if command -v mke2fs >/dev/null 2>&1; then
  rm -f "$OUT_DIR/sample_disk.img"
  mke2fs -q -t ext2 -d "$DISK_TMP" "$OUT_DIR/sample_disk.img" 2M
  echo "  [OK] sample_disk.img (ext2)"
else
  echo "  [SKIP] mke2fs not found — install e2fsprogs to generate sample_disk.img"
fi
rm -rf "$DISK_TMP"

# 3. Binary ELF sample (for strings / objdump / r2 / yara)
if command -v gcc >/dev/null 2>&1; then
  SRC_TMP="$(mktemp --suffix=.c)"
  cat > "$SRC_TMP" <<'C'
#include <stdio.h>
static const char *FLAG = "VIGIL{elf_r2_strings_ok}";
int main(void) {
    puts(FLAG);
    return 0;
}
C
  gcc -O0 "$SRC_TMP" -o "$OUT_DIR/sample_binary.elf"
  rm -f "$SRC_TMP"
  echo "  [OK] sample_binary.elf"
else
  echo "  [SKIP] gcc not found — install build-essential to generate sample_binary.elf"
fi

# 4. Firmware sample with embedded ZIP (for binwalk)
python3 - "$OUT_DIR/sample_firmware.bin" <<'PY'
import io, sys, zipfile
zbuf = io.BytesIO()
with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("embedded_flag.txt", "VIGIL{binwalk_carve_ok}\n")
prefix = b"FW_HDR_V1\x00" + b"\x00" * 128
open(sys.argv[1], "wb").write(prefix + zbuf.getvalue())
PY
echo "  [OK] sample_firmware.bin"

# 5. Minimal YARA rule (for yara)
cat > "$OUT_DIR/sample.yar" <<'YAR'
rule VigilTestMarker {
    strings:
        $a = "VIGIL{" ascii
    condition:
        $a
}
YAR
echo "  [OK] sample.yar"

echo "Done."
