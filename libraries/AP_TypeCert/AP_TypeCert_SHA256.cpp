#include "AP_TypeCert_SHA256.h"
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr(uint32_t x, uint8_t n) { return (x >> n) | (x << (32 - n)); }

void AP_TypeCert_SHA256::reset()
{
    static const uint32_t H0[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    memcpy(state, H0, sizeof(state));
    bitlen = 0;
    buflen = 0;
}

void AP_TypeCert_SHA256::transform(const uint8_t block[64])
{
    uint32_t w[64];
    for (uint8_t i = 0; i < 16; i++) {
        w[i] = (uint32_t(block[i*4]) << 24) | (uint32_t(block[i*4+1]) << 16) |
               (uint32_t(block[i*4+2]) << 8) | uint32_t(block[i*4+3]);
    }
    for (uint8_t i = 16; i < 64; i++) {
        const uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        const uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (uint8_t i = 0; i < 64; i++) {
        const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = h + S1 + ch + K[i] + w[i];
        const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void AP_TypeCert_SHA256::update(const uint8_t *data, size_t len)
{
    bitlen += uint64_t(len) * 8;
    while (len > 0) {
        if (buflen == 0 && len >= 64) {
            transform(data);
            data += 64;
            len -= 64;
            continue;
        }
        const size_t n = (len < size_t(64 - buflen)) ? len : size_t(64 - buflen);
        memcpy(&buf[buflen], data, n);
        buflen += n;
        data += n;
        len -= n;
        if (buflen == 64) {
            transform(buf);
            buflen = 0;
        }
    }
}

void AP_TypeCert_SHA256::update_zeros(size_t len)
{
    static const uint8_t zeros[64] {};
    while (len > 0) {
        const size_t n = len > sizeof(zeros) ? sizeof(zeros) : len;
        update(zeros, n);
        len -= n;
    }
}

void AP_TypeCert_SHA256::final(uint8_t digest[DIGEST_LEN])
{
    const uint64_t total_bits = bitlen;
    const uint8_t pad80 = 0x80;
    update(&pad80, 1);
    const uint8_t zero = 0;
    while (buflen != 56) {
        update(&zero, 1);
    }
    uint8_t lenbuf[8];
    for (uint8_t i = 0; i < 8; i++) {
        lenbuf[i] = uint8_t(total_bits >> (56 - 8*i));
    }
    update(lenbuf, 8);
    for (uint8_t i = 0; i < 8; i++) {
        digest[i*4]   = uint8_t(state[i] >> 24);
        digest[i*4+1] = uint8_t(state[i] >> 16);
        digest[i*4+2] = uint8_t(state[i] >> 8);
        digest[i*4+3] = uint8_t(state[i]);
    }
    reset();
}

bool ap_tc_hash_image(const uint8_t *img, uint32_t image_size,
                      uint32_t desc_ofs, uint32_t manifest_ofs, uint32_t manifest_len,
                      uint8_t digest[AP_TypeCert_SHA256::DIGEST_LEN])
{
    struct Region { uint32_t start; uint32_t len; } regions[2];
    regions[0].start = desc_ofs + 8;
    regions[0].len = 92;
    regions[1].start = manifest_ofs + 8;
    regions[1].len = manifest_len - 8;
    if (regions[1].start < regions[0].start) {
        const Region tmp = regions[0];
        regions[0] = regions[1];
        regions[1] = tmp;
    }
    if (regions[1].start + regions[1].len > image_size ||
        regions[0].start + regions[0].len > regions[1].start) {
        return false;
    }
    AP_TypeCert_SHA256 sha;
    uint32_t ofs = 0;
    for (const auto &r : regions) {
        sha.update(&img[ofs], r.start - ofs);
        sha.update_zeros(r.len);
        ofs = r.start + r.len;
    }
    sha.update(&img[ofs], image_size - ofs);
    sha.final(digest);
    return true;
}
