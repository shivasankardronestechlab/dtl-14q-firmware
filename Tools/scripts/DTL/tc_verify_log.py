#!/usr/bin/env python3
'''
Verify a DTL-14Q signed flight log (DGCA Clause 7.1 checklist 4 i).

  tc_verify_log.py LOG.BIN [--sig LOG.SIG] [--fmkey HEX ...] [--registry FILE]

Checks:
  1. the .SIG signature is valid for the flight-module key it names
  2. the SHA-256 of the first `bytes` bytes of the .BIN matches the .SIG
  3. optionally, that the FM key is one registered for the fleet
     (--fmkey, or a JSON registry {"units": [{"uid": .., "fmkey": ..}]})
Bytes after the signed prefix (possible after a crash) are reported as
an unsigned tail. Exit code 0 only if everything checks out.
'''
import sys
import os
import hashlib
import struct
import json
import argparse


def parse_sig(path):
    fields = {}
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        k, _, v = line.partition(' ')
        fields[k] = v
    if fields.get('DTL-LOGSIG') != '1':
        sys.exit('not a DTL-LOGSIG v1 file')
    return fields


def signed_message(f):
    name = f['file'].encode('ascii')[:16].ljust(16, b'\0')
    return (b'DTLLOG01' + name + struct.pack('<Q', int(f['bytes'])) +
            bytes.fromhex(f['sha256']) + bytes.fromhex(f['uid']) +
            bytes.fromhex(f['fmkey']) + bytes([int(f['final'])]))


def main():
    p = argparse.ArgumentParser(description='verify a DTL-14Q signed log')
    p.add_argument('log')
    p.add_argument('--sig')
    p.add_argument('--fmkey', action='append', default=[])
    p.add_argument('--registry')
    a = p.parse_args()
    import monocypher
    sig_path = a.sig or os.path.splitext(a.log)[0] + '.SIG'
    f = parse_sig(sig_path)
    ok = True

    if monocypher.signature_check(bytes.fromhex(f['sig']), bytes.fromhex(f['fmkey']), signed_message(f)):
        print('signature        OK (flight-module key %s)' % f['fmkey'])
    else:
        print('signature        FAIL')
        ok = False

    data = open(a.log, 'rb').read()
    n = int(f['bytes'])
    if len(data) < n:
        print('log length       FAIL (log has %u bytes, signature covers %u)' % (len(data), n))
        ok = False
    else:
        digest = hashlib.sha256(data[:n]).hexdigest()
        if digest == f['sha256']:
            print('log contents     OK (%u bytes signed)' % n)
        else:
            print('log contents     FAIL (signed part of the log was changed)')
            ok = False
        if len(data) > n:
            print('unsigned tail    %u bytes after the last signature (final=%s)' % (len(data) - n, f['final']))
    if os.path.basename(a.log) != f['file']:
        print('file name        WARNING: signature is for %s' % f['file'])

    registered = set(k.lower() for k in a.fmkey)
    if a.registry:
        for u in json.load(open(a.registry)).get('units', []):
            registered.add(u['fmkey'].lower())
    if registered:
        if f['fmkey'].lower() in registered:
            print('registered key   OK (FC uid %s)' % f['uid'])
        else:
            print('registered key   FAIL (key not registered for any unit)')
            ok = False
    print('RESULT: %s' % ('VALID' if ok else 'INVALID'))
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
