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

## Flight-module key and signed logs (FW-01, FW-07)

On first boot the FC generates its own ed25519 flight-module (FM) key from
the hardware RNG and keeps it in a dedicated storage area. `@SYS/storage.bin`
and `@SYS/crash_dump.bin` are removed from MAVLink file access on this build
so the key cannot be read out. The public key is reported to the GCS and in
every log (`TC FMKEY1/2`); register it per unit with the CB.

Every `.BIN` log gets a `.SIG` file, rewritten every 10 s and when the log
closes, holding a SHA-256 of the log bytes signed with the FM key. Check a
log with:

```bash
Tools/scripts/DTL/tc_verify_log.py 00000024.BIN --fmkey <registered FM key>
```

## Secure change of locked parameters (FW-06)

Locked parameters can only be changed by a bundle signed with the
manufacturer key:

```bash
Tools/scripts/DTL/tc_param_bundle.py build/Drones_TechLab_H7DV1/processed_defaults.parm \
    <DTL private key> TCPARAM.DAT --seq 1 --set WP_SPD=8
```

Copy it to `/APM/TCPARAM.DAT` on the FC (MAVFTP). At boot the FC checks the
signature, the target unit and the sequence number (no rollback), applies the
values without saving them, and uses the data checksum in the bundle as the
registered one. A bad bundle fails the POST. Deleting the file returns the
UAS to the certified firmware defaults.

## Hardware pairing (FW-05)

Each unit has a pairing file signed with the manufacturer key that lists
the DroneCAN parts belonging to it (2x F9P GPS, battery monitor) by their
hardware unique IDs, and is bound to the FC's own unique ID. The FC will
not arm when the file is missing or invalid, when a listed part is not on
the bus, or when an unlisted DroneCAN part is. On connection the FC
reports every DroneCAN part as `TC n<node> <unique id> <role|unpaired>`;
the factory uses those lines to make the file:

```bash
Tools/scripts/DTL/tc_pairing.py <DTL private key> TCPAIR.DAT --fc <FC uid> --seq 1 \
    --part GPS1=<uid> --part GPS2=<uid> --part BATT=<uid>
```

Copy it to `/APM/TCPAIR.DAT` over MAVFTP. The FC uid is the `uid` line of
any `.SIG` file. Replacing a part needs a new file with a higher `--seq`.
PWM ESCs and the RC receiver carry no electronic ID and are covered by the
tamper seals.

## GCS pairing key (MAVLink2 signing)

The FC will not arm until a MAVLink2 signing key is stored. On this build
the key can only be set or cleared over USB (under the FC tamper seal);
over a radio link only a GCS that already holds the key can replace it,
and signing can not be switched off per port. Unsigned and wrongly signed
commands from telemetry links are ignored. Set the key from Orbyxa
(Application Settings, MAVLink signing) while connected over USB.
