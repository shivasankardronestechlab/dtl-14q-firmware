# DTL-14Q firmware

ArduCopter 4.7 based firmware for the Drones TechLab 14-inch survey / RPTO
quadcopter, built for DGCA India type certification.

- Upstream base: `Copter-4.7.3` (ArduPilot stable, tag `Copter-4.7.3`).
- Board: `Drones_TechLab_H7DV1` (Matek H743 Slim V4), board ID 5714.
- Working branch: `dtl-14q-main`.

## Release build (signed, with registered checksums)

```bash
Tools/scripts/DTL/build_release.sh <DTL private key> <output dir>
```

This builds the firmware, writes the signed DGCA registered checksums
(code and data SHA-256) into the image, signs the image for the secure
bootloader, and writes `registered_checksums.json` for the CB.

## Build steps in detail

```bash
# Python 3.11 venv with pymonocypher==3.1.3.2 empy==3.3.4 pexpect future intelhex pyserial
Tools/scripts/build_bootloaders.py Drones_TechLab_H7DV1 \
    --signing-key=<DTL public key> --omit-ardupilot-keys
./waf configure --board Drones_TechLab_H7DV1 --signed-fw
./waf copter
Tools/scripts/signing/make_secure_fw.py build/Drones_TechLab_H7DV1/bin/arducopter.apj <DTL private key>
```

The bootloader committed in `Tools/bootloaders/Drones_TechLab_H7DV1_bl.bin`
holds a **development** public key only. Production units get a bootloader
built with the company production key, which is never stored in this repo.

## Certification features

Compliance parameters are embedded read-only in
`libraries/AP_HAL_ChibiOS/hwdef/Drones_TechLab_H7DV1/defaults.parm`.
Requirement IDs (FW-xx) follow the firmware plan document.

## Power-on self-test (FW-02, FW-03)

`libraries/AP_TypeCert` computes at every boot:

- **Code checksum:** SHA-256 of the flashed image, with the app_descriptor
  (CRCs and firmware signature) and the manifest contents blanked.
- **Data checksum:** SHA-256 of every `@READONLY` parameter, sorted by name.

Both are compared with the registered checksums in the signed manifest. The
result and both checksums are sent to the GCS on connection and written at
the start of every log (`TC POST`, `TC CODE1/2`, `TC DATA1/2`). Any failure
blocks arming, including forced arming. A firmware change since the
previous boot is recorded.

`Tools/scripts/DTL/tc_manifest.py show <apj>` lets anyone recompute the
code checksum from a release file. `Tools/scripts/DTL/test/tc_host_test.cpp`
checks the SHA-256 code against FIPS test vectors and the Python tool.
