# DTL-14Q firmware

ArduCopter 4.7 based firmware for the Drones TechLab 14-inch survey / RPTO
quadcopter, built for DGCA India type certification.

- Upstream base: `Copter-4.7.3` (ArduPilot stable, tag `Copter-4.7.3`).
- Board: `Drones_TechLab_H7DV1` (Matek H743 Slim V4), board ID 5714.
- Working branch: `dtl-14q-main`.

## Build (signed)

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
