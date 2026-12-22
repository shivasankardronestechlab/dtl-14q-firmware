#!/usr/bin/env python3
'''
DTL-14Q registered checksum tool (DGCA Certification Scheme, Clause 7.1 a.ii)

  tc_manifest.py data-hash DEFAULTS_PARM
      print the SHA-256 data checksum of the compliance (@READONLY)
      parameters in a defaults file

  tc_manifest.py sign APJ DEFAULTS_PARM PRIVATE_KEY [--report FILE]
      compute the code and data checksums of a built firmware, write the
      signed manifest into the APJ image and fix up the image CRCs.
      Run this BEFORE Tools/scripts/signing/make_secure_fw.py.

  tc_manifest.py show APJ
      print the registered checksums held in an APJ, and recompute the code
      checksum from the image so the two can be compared (for the CB)

The checksum rules must match libraries/AP_TypeCert/AP_TypeCert.cpp:
  code: SHA-256 over the image, with the 92 bytes after the app_descriptor
        magic and the manifest bytes after its magic fed as zeros
  data: SHA-256 over the @READONLY parameters sorted by name, each as
        name + '=' + float32 little-endian value + '\\n'
'''

import sys
import os
import struct
import json
import base64
import zlib
import hashlib
import argparse

APP_DESC_MAGIC = b'\x41\xa3\xe5\xf2\x65\x69\x92\x07'   # signed app_descriptor
APP_DESC_EXCL = 92
TC_MAGIC = b'DTLTCMF1'
TC_FORMAT = 1
TC_LEN = 8 + 4 + 4 + 32 + 32 + 64
TC_SIGNED_LEN = 4 + 4 + 32 + 32   # bytes [8, 80) are signed


def read_locked_params(path):
    '''return {name: float32 value} for every @READONLY line'''
    params = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        toks = line.replace(',', ' ').replace('=', ' ').replace('\t', ' ').split()
        if len(toks) >= 3 and toks[2] == '@READONLY':
            params[toks[0]] = struct.unpack('<f', struct.pack('<f', float(toks[1])))[0]
    return params


def data_hash(params):
    h = hashlib.sha256()
    for name in sorted(params.keys()):
        h.update(name.encode('ascii') + b'=' + struct.pack('<f', params[name]) + b'\n')
    return h.digest()


def find_unique(img, magic, what):
    ofs = img.find(magic)
    if ofs == -1:
        sys.exit("%s not found in image" % what)
    if img.find(magic, ofs + 1) != -1:
        sys.exit("%s found more than once in image" % what)
    return ofs


def code_hash(img):
    d = find_unique(img, APP_DESC_MAGIC, 'signed app_descriptor')
    m = find_unique(img, TC_MAGIC, 'TC manifest')
    regions = sorted([(d + 8, APP_DESC_EXCL), (m + 8, TC_LEN - 8)])
    h = hashlib.sha256()
    ofs = 0
    for start, length in regions:
        h.update(img[ofs:start])
        h.update(bytes(length))
        ofs = start + length
    h.update(img[ofs:])
    return h.digest()


def load_apj(path):
    d = json.load(open(path))
    img = bytearray(zlib.decompress(base64.b64decode(d['image'])))
    return d, img


def fix_crcs(img):
    '''recompute app_descriptor CRCs as the waf build does'''
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    from uploader import crc32
    ofs = find_unique(img, APP_DESC_MAGIC, 'signed app_descriptor') + 8
    crc1 = crc32(bytearray(img[:ofs])) & 0xFFFFFFFF
    crc2 = crc32(bytearray(img[ofs + APP_DESC_EXCL:])) & 0xFFFFFFFF
    img[ofs:ofs + 8] = struct.pack('<II', crc1, crc2)


def load_private_key(path):
    key = open(path).read()
    prefix = 'PRIVATE_KEYV1:'
    if not key.startswith(prefix):
        sys.exit('Invalid private key file')
    raw = base64.b64decode(key[len(prefix):])
    if len(raw) != 32:
        sys.exit('Bad key length')
    return raw


def cmd_sign(args):
    import monocypher
    d, img = load_apj(args.apj)
    params = read_locked_params(args.defaults)
    dh = data_hash(params)
    ch = code_hash(img)
    body = struct.pack('<II32s32s', TC_FORMAT, 0, ch, dh)
    sig = monocypher.signature_sign(load_private_key(args.key), body)
    m = find_unique(img, TC_MAGIC, 'TC manifest')
    img[m + 8:m + TC_LEN] = body + sig
    if code_hash(img) != ch:
        sys.exit('internal error: code checksum depends on manifest')
    fix_crcs(img)
    d['image'] = base64.b64encode(zlib.compress(bytes(img), 9)).decode('utf-8')
    with open(args.apj, 'w') as f:
        f.write(json.dumps(d, indent=4))
    report = {
        'firmware': os.path.basename(args.apj),
        'board_id': d.get('board_id'),
        'git_identity': d.get('git_identity'),
        'code_sha256': ch.hex(),
        'data_sha256': dh.hex(),
        'locked_parameters': {k: params[k] for k in sorted(params)},
    }
    print('code SHA-256: %s' % ch.hex())
    print('data SHA-256: %s (%u locked parameters)' % (dh.hex(), len(params)))
    if args.report:
        with open(args.report, 'w') as f:
            json.dump(report, f, indent=2)
        print('wrote %s' % args.report)


def cmd_show(args):
    d, img = load_apj(args.apj)
    m = find_unique(img, TC_MAGIC, 'TC manifest')
    fmt, _, ch, dh = struct.unpack('<II32s32s', bytes(img[m + 8:m + 8 + TC_SIGNED_LEN]))
    print('manifest format: %u' % fmt)
    print('registered code SHA-256: %s' % ch.hex())
    print('registered data SHA-256: %s' % dh.hex())
    actual = code_hash(img)
    print('computed   code SHA-256: %s %s' % (actual.hex(), 'MATCH' if actual == ch else 'MISMATCH'))


def main():
    p = argparse.ArgumentParser(description='DTL-14Q registered checksum tool')
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('data-hash')
    s.add_argument('defaults')
    s = sub.add_parser('sign')
    s.add_argument('apj')
    s.add_argument('defaults')
    s.add_argument('key')
    s.add_argument('--report')
    s = sub.add_parser('show')
    s.add_argument('apj')
    args = p.parse_args()
    if args.cmd == 'data-hash':
        params = read_locked_params(args.defaults)
        print('%s (%u locked parameters)' % (data_hash(params).hex(), len(params)))
    elif args.cmd == 'sign':
        cmd_sign(args)
    else:
        cmd_show(args)


if __name__ == '__main__':
    main()
