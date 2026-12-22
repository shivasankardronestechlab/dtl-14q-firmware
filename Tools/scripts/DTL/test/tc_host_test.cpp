/*
  Host test for the DGCA checksum code (no ArduPilot HAL needed).

  1. SHA-256 against FIPS 180-2 test vectors
  2. ap_tc_hash_image() on a real firmware image, printed so it can be
     compared with tc_manifest.py

  build: g++ -O2 -I libraries/AP_TypeCert Tools/scripts/DTL/test/tc_host_test.cpp \
             libraries/AP_TypeCert/AP_TypeCert_SHA256.cpp -o tc_host_test
  run:   ./tc_host_test IMAGE.bin DESC_OFS MANIFEST_OFS
 */
#include "AP_TypeCert_SHA256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

static void hex(const uint8_t *d, char *out)
{
    for (int i = 0; i < 32; i++) sprintf(out + 2*i, "%02x", d[i]);
}

static int check(const char *msg, size_t repeat, const char *expect)
{
    AP_TypeCert_SHA256 sha;
    for (size_t i = 0; i < repeat; i++) sha.update((const uint8_t *)msg, strlen(msg));
    uint8_t d[32]; char h[65];
    sha.final(d); hex(d, h);
    const bool ok = strcmp(h, expect) == 0;
    printf("%s sha256 vector (%zu x %zu bytes)\n", ok ? "PASS" : "FAIL", repeat, strlen(msg));
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    int fails = 0;
    fails += check("", 1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    fails += check("abc", 1, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    fails += check("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1,
                   "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    fails += check("a", 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    if (argc == 4) {
        FILE *f = fopen(argv[1], "rb");
        if (!f) { perror("open"); return 1; }
        std::vector<uint8_t> img;
        int c;
        while ((c = fgetc(f)) != EOF) img.push_back(uint8_t(c));
        fclose(f);
        uint8_t d[32]; char h[65];
        if (!ap_tc_hash_image(img.data(), img.size(), strtoul(argv[2], nullptr, 0),
                              strtoul(argv[3], nullptr, 0), 8+4+4+32+32+64, d)) {
            printf("FAIL hash_image regions\n");
            return 1;
        }
        hex(d, h);
        printf("code sha256 %s\n", h);
    }
    return fails;
}
