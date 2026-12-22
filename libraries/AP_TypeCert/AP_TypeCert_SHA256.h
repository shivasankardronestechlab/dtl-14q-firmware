#pragma once

/*
  Small, dependency-free SHA-256 (FIPS 180-4) used for the DGCA
  registered checksums. SHA-2 is required by Clause 7.1 a.ii(c).
 */

#include <stdint.h>
#include <stddef.h>

class AP_TypeCert_SHA256 {
public:
    static constexpr uint8_t DIGEST_LEN = 32;

    AP_TypeCert_SHA256() { reset(); }
    void reset();
    void update(const uint8_t *data, size_t len);
    // feed len zero bytes (used to blank excluded regions of the image)
    void update_zeros(size_t len);
    void final(uint8_t digest[DIGEST_LEN]);

private:
    void transform(const uint8_t block[64]);

    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    uint8_t buflen;
};

/*
  SHA-256 of a firmware image with two regions fed as zeros:
   - the 92 bytes after the signed app_descriptor magic at desc_ofs
     (CRCs, size, git hash and firmware signature)
   - the manifest contents after its 8 byte magic at manifest_ofs
  This is the DGCA "code checksum". It must match
  Tools/scripts/DTL/tc_manifest.py. Returns false if the regions are
  inconsistent with the image size.
 */
bool ap_tc_hash_image(const uint8_t *img, uint32_t image_size,
                      uint32_t desc_ofs, uint32_t manifest_ofs, uint32_t manifest_len,
                      uint8_t digest[AP_TypeCert_SHA256::DIGEST_LEN]);
