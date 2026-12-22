#!/usr/bin/env bash
# Build, register and sign a DTL-14Q firmware for Drones_TechLab_H7DV1.
#
#   Tools/scripts/DTL/build_release.sh PRIVATE_KEY OUTDIR
#
# Steps (order matters):
#   1. build with the secure bootloader already in Tools/bootloaders
#   2. tc_manifest.py sign: write the signed registered checksums (code and
#      data SHA-256) into the image
#   3. make_secure_fw.py: sign the whole image for the secure bootloader
#   4. tc_manifest.py show: confirm the registered code checksum matches
# Outputs: OUTDIR/arducopter.apj, OUTDIR/arducopter.bin and
# OUTDIR/registered_checksums.json (the values submitted to the CB).
set -euo pipefail
KEY="$1"
OUT="$2"
BOARD=Drones_TechLab_H7DV1
cd "$(dirname "$0")/../../.."
mkdir -p "$OUT"
./waf configure --board "$BOARD" --signed-fw
./waf copter
cp "build/$BOARD/bin/arducopter.apj" "$OUT/arducopter.apj"
python3 Tools/scripts/DTL/tc_manifest.py sign "$OUT/arducopter.apj" \
    "build/$BOARD/processed_defaults.parm" "$KEY" --report "$OUT/registered_checksums.json"
python3 Tools/scripts/signing/make_secure_fw.py "$OUT/arducopter.apj" "$KEY"
python3 Tools/scripts/DTL/tc_manifest.py show "$OUT/arducopter.apj"
python3 - "$OUT/arducopter.apj" "$OUT/arducopter.bin" <<'PY'
import sys, json, zlib, base64
d = json.load(open(sys.argv[1]))
open(sys.argv[2], 'wb').write(zlib.decompress(base64.b64decode(d['image'])))
PY
echo "Release written to $OUT"
