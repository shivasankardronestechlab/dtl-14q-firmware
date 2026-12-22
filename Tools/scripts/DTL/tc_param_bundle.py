#!/usr/bin/env python3
'''
Make a signed compliance-parameter bundle for the DTL-14Q
(DGCA Clause 7.1 c, secure change of flight parameters).

  tc_param_bundle.py DEFAULTS_PARM PRIVATE_KEY OUT.DAT --seq N \\
        --set NAME=VALUE [--set ...] [--uid HEX]

The bundle may only change parameters that are @READONLY in the firmware
defaults. It carries the new registered data checksum, computed the same
way as the firmware (tc_manifest.py). Copy OUT.DAT to /APM/TCPARAM.DAT on
the FC's SD card (over MAVFTP); it is checked and applied at the next
boot. --seq must be higher than any bundle applied before on that unit.
--uid limits the bundle to one FC (16 byte hex as shown in the .SIG file);
without it the bundle applies to any unit.
'''
import sys
import os
import struct
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tc_manifest  # noqa: E402

MAGIC = b'DTLPRM01'


def main():
    p = argparse.ArgumentParser(description='make a signed DTL-14Q parameter bundle')
    p.add_argument('defaults')
    p.add_argument('key')
    p.add_argument('out')
    p.add_argument('--seq', type=int, required=True)
    p.add_argument('--set', action='append', default=[], required=True)
    p.add_argument('--uid', default='')
    a = p.parse_args()
    import monocypher

    params = tc_manifest.read_locked_params(a.defaults)
    changes = []
    for s in a.set:
        name, _, val = s.partition('=')
        if name not in params:
            sys.exit('%s is not a locked (@READONLY) parameter' % name)
        if len(name) > 16:
            sys.exit('name too long: %s' % name)
        v = struct.unpack('<f', struct.pack('<f', float(val)))[0]
        params[name] = v
        changes.append((name, v))
    uid = bytes.fromhex(a.uid) if a.uid else bytes(16)
    if len(uid) > 16:
        sys.exit('uid too long')
    uid = uid.ljust(16, b'\0')
    dh = tc_manifest.data_hash(params)
    body = MAGIC + struct.pack('<I16s32sH', a.seq, uid, dh, len(changes))
    for name, v in changes:
        body += struct.pack('<16sf', name.encode('ascii'), v)
    sig = monocypher.signature_sign(tc_manifest.load_private_key(a.key), body)
    with open(a.out, 'wb') as f:
        f.write(body + sig)
    print('wrote %s: seq %u, %u change(s), new data SHA-256 %s' % (a.out, a.seq, len(changes), dh.hex()))


if __name__ == '__main__':
    main()
