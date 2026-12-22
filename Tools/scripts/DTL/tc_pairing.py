#!/usr/bin/env python3
'''
Make a signed hardware pairing file for one DTL-14Q unit
(DGCA Clause 7.1, pairing of the flight module with its parts).

  tc_pairing.py PRIVATE_KEY OUT.DAT --fc FC_UID --seq N \\
        --part ROLE=UID [--part ...]

FC_UID is the 16 byte hex unique ID of the FC (the "uid" line of any .SIG
log signature file). Each part is a DroneCAN node's hardware unique ID as
the FC reports it on connection ("TC n<node> <uid> unpaired"), with a role
name such as GPS1, GPS2 or BATT.

Copy OUT.DAT to /APM/TCPAIR.DAT on the FC's SD card (over MAVFTP). At boot
the FC checks the signature, that the file is for this FC and that --seq
is not lower than the last pairing file applied. The UAS will not arm
while a listed part is missing or an unlisted DroneCAN part is connected.
'''
import sys
import os
import struct
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tc_manifest  # noqa: E402

MAGIC = b'DTLPAIR1'
MAX_PARTS = 8


def parse_uid(s):
    b = bytes.fromhex(s)
    if len(b) == 0 or len(b) > 16:
        sys.exit('bad unique ID: %s' % s)
    return b.ljust(16, b'\0')


def main():
    p = argparse.ArgumentParser(description='make a signed DTL-14Q pairing file')
    p.add_argument('key')
    p.add_argument('out')
    p.add_argument('--fc', required=True, help='FC unique ID (hex)')
    p.add_argument('--seq', type=int, required=True)
    p.add_argument('--part', action='append', default=[], required=True, help='ROLE=UID')
    a = p.parse_args()
    import monocypher

    parts = []
    for s in a.part:
        role, _, uid = s.partition('=')
        if not role or len(role) > 15:
            sys.exit('role must be 1 to 15 characters: %s' % role)
        parts.append((role, parse_uid(uid)))
    if len(parts) > MAX_PARTS:
        sys.exit('at most %u parts' % MAX_PARTS)
    if len(set(u for _, u in parts)) != len(parts):
        sys.exit('duplicate part unique ID')
    body = MAGIC + struct.pack('<I16sB3x', a.seq, parse_uid(a.fc), len(parts))
    for role, uid in parts:
        body += struct.pack('<16s16s', uid, role.encode('ascii'))
    sig = monocypher.signature_sign(tc_manifest.load_private_key(a.key), body)
    with open(a.out, 'wb') as f:
        f.write(body + sig)
    print('wrote %s: seq %u, FC %s, %u part(s): %s' % (
        a.out, a.seq, parse_uid(a.fc).hex(), len(parts), ', '.join(r for r, _ in parts)))


if __name__ == '__main__':
    main()
