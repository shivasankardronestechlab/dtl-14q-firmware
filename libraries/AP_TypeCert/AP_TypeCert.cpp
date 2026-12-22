#include "AP_TypeCert.h"

#if AP_TYPECERT_ENABLED

#include <AP_HAL/AP_HAL.h>
#include <AP_Math/AP_Math.h>
#include <GCS_MAVLink/GCS.h>
#include <AP_CheckFirmware/AP_CheckFirmware.h>
#include <AP_CheckFirmware/monocypher.h>
#include <AP_Filesystem/AP_Filesystem.h>
#include <AP_Logger/AP_Logger.h>
#include <stdio.h>
#include <string.h>

#if AP_SIGNED_FIRMWARE && AP_CHECK_FIRMWARE_ENABLED
#define AP_TC_HAVE_BOOTLOADER_KEYS 1
#else
#define AP_TC_HAVE_BOOTLOADER_KEYS 0
#endif

#if CONFIG_HAL_BOARD == HAL_BOARD_CHIBIOS && AP_CHECK_FIRMWARE_ENABLED
#define AP_TC_HAVE_CODE_HASH 1
extern const app_descriptor_t app_descriptor;
#else
#define AP_TC_HAVE_CODE_HASH 0
#endif

extern const AP_HAL::HAL &hal;

AP_TypeCert *AP_TypeCert::_singleton;

/*
  The registered checksum manifest. Only the magic is set here; the rest
  is filled in after the build by Tools/scripts/DTL/tc_manifest.py and is
  then covered by the firmware signature. It is volatile so that the
  compiler reads the flashed bytes rather than this all-zero initializer.
 */
__attribute__((used))
const volatile struct ap_tc_manifest ap_tc_manifest_data = {
    { 'D', 'T', 'L', 'T', 'C', 'M', 'F', '1' },
    0, 0, {}, {}, {}
};

const AP_Param::GroupInfo AP_TypeCert::var_info[] = {
    // @Param: FWID
    // @DisplayName: Last firmware ID
    // @Description: First 4 bytes of the code checksum seen at the previous boot. Used to record firmware changes. Internal use only.
    // @User: Advanced
    AP_GROUPINFO_FLAGS("FWID", 1, AP_TypeCert, _last_fw_id, 0, AP_PARAM_FLAG_INTERNAL_USE_ONLY),

    AP_GROUPEND
};

AP_TypeCert::AP_TypeCert()
{
    if (_singleton != nullptr) {
        AP_HAL::panic("Too many AP_TypeCert");
    }
    _singleton = this;
    AP_Param::setup_object_defaults(this, var_info);
}

void AP_TypeCert::to_hex(const uint8_t *data, uint8_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";
    for (uint8_t i = 0; i < len; i++) {
        out[i*2] = hexchars[data[i] >> 4];
        out[i*2+1] = hexchars[data[i] & 0x0f];
    }
    out[len*2] = 0;
}

bool AP_TypeCert::read_manifest(struct ap_tc_manifest &m) const
{
    const volatile uint8_t *src = (const volatile uint8_t *)&ap_tc_manifest_data;
    uint8_t *dst = (uint8_t *)&m;
    for (uint16_t i = 0; i < sizeof(m); i++) {
        dst[i] = src[i];
    }
    // an unprovisioned manifest has format_version 0
    return m.format_version == AP_TC_MANIFEST_FORMAT;
}

/*
  SHA-256 over the flashed application image (FW-02, code part).
  Two regions are fed as zeros so the result does not depend on values
  written after the build:
   - the 92 bytes after the app_descriptor magic (CRCs, size, git hash,
     firmware signature)
   - the manifest contents after its magic
 */
bool AP_TypeCert::compute_code_hash()
{
#if AP_TC_HAVE_CODE_HASH
    const uint8_t *flash = (const uint8_t *)FLASH_LOAD_ADDRESS;
    const volatile app_descriptor_t *ad = &app_descriptor;
    const uint32_t image_size = ad->image_size;
    const uint32_t flash_size = (BOARD_FLASH_SIZE * 1024U) - (FLASH_LOAD_ADDRESS - 0x08000000U);
    if (image_size == 0 || image_size > flash_size) {
        return false;
    }
    return ap_tc_hash_image(flash, image_size,
                      uint32_t((const uint8_t *)ad - flash),
                      uint32_t((const uint8_t *)&ap_tc_manifest_data - flash),
                      sizeof(ap_tc_manifest), code_hash);
#else
    return false;
#endif
}

/*
  SHA-256 over every compliance (@READONLY) parameter (FW-02, data part).
  Parameters are sorted by name. Each contributes:
     name bytes, '=', 4 byte little-endian IEEE754 float32 of the value, '\n'
  The value used is the one in effect now, so a tampered parameter store
  is caught even though the parameter is read-only.
 */
bool AP_TypeCert::compute_data_hash()
{
    struct Entry {
        char name[AP_MAX_NAME_SIZE+1];
        float value;
    };
    const uint16_t max_entries = 128;
    Entry *entries = NEW_NOTHROW Entry[max_entries];
    if (entries == nullptr) {
        return false;
    }
    uint16_t count = 0;
    bool overflow = false;

    AP_Param::ParamToken token {};
    enum ap_var_type ptype;
    for (AP_Param *ap = AP_Param::first(&token, &ptype);
         ap != nullptr;
         ap = AP_Param::next_scalar(&token, &ptype)) {
        if (!ap->is_read_only()) {
            continue;
        }
        if (count >= max_entries) {
            overflow = true;
            break;
        }
        Entry &e = entries[count++];
        ap->copy_name_token(token, e.name, sizeof(e.name), true);
        e.name[AP_MAX_NAME_SIZE] = 0;
        e.value = ap->cast_to_float(ptype);
    }

    // insertion sort by name; the list is short
    for (uint16_t i = 1; i < count; i++) {
        Entry tmp = entries[i];
        int32_t j = int32_t(i) - 1;
        while (j >= 0 && strcmp(entries[j].name, tmp.name) > 0) {
            entries[j+1] = entries[j];
            j--;
        }
        entries[j+1] = tmp;
    }

    AP_TypeCert_SHA256 sha;
    for (uint16_t i = 0; i < count; i++) {
        const uint8_t eq = '=';
        const uint8_t nl = '\n';
        uint8_t vbytes[4];
        uint32_t bits;
        memcpy(&bits, &entries[i].value, sizeof(bits));
        vbytes[0] = bits & 0xFF;
        vbytes[1] = (bits >> 8) & 0xFF;
        vbytes[2] = (bits >> 16) & 0xFF;
        vbytes[3] = (bits >> 24) & 0xFF;
        sha.update((const uint8_t *)entries[i].name, strlen(entries[i].name));
        sha.update(&eq, 1);
        sha.update(vbytes, sizeof(vbytes));
        sha.update(&nl, 1);
    }
    sha.final(data_hash);
    num_locked_params = count;
    delete[] entries;
    return !overflow && count > 0;
}

/*
  verify a signature made with the manufacturer key. The trusted public
  keys are the ones compiled into the secure bootloader, so firmware,
  registered checksums and parameter bundles share one root of trust.
  SITL has no bootloader; it reads a test key from tc_test_pubkey.dat.
 */
bool AP_TypeCert::verify_oem_signature(const uint8_t *msg, size_t len, const uint8_t sig[64]) const
{
#if AP_TC_HAVE_BOOTLOADER_KEYS
    const struct ap_secure_data *sec = AP_CheckFirmware::find_public_keys();
    if (sec == nullptr) {
        return false;
    }
    const uint8_t zero_key[AP_PUBLIC_KEY_LEN] {};
    for (const auto &pk : sec->public_key) {
        if (memcmp(pk.key, zero_key, AP_PUBLIC_KEY_LEN) == 0) {
            continue;
        }
        if (crypto_check(sig, pk.key, msg, len) == 0) {
            return true;
        }
    }
    return false;
#elif CONFIG_HAL_BOARD == HAL_BOARD_SITL
    // test key for simulation only: 32 raw bytes
    uint8_t key[32];
    const int fd = AP::FS().open("tc_test_pubkey.bin", O_RDONLY);
    if (fd == -1) {
        return false;
    }
    const bool ok = AP::FS().read(fd, key, sizeof(key)) == sizeof(key);
    AP::FS().close(fd);
    return ok && crypto_check(sig, key, msg, len) == 0;
#else
    return false;
#endif
}

void AP_TypeCert::get_uid(uint8_t uid[16]) const
{
    memset(uid, 0, 16);
    uint8_t buf[50];
    uint8_t len = sizeof(buf);
    if (hal.util->get_system_id_unformatted(buf, len)) {
        memcpy(uid, buf, MIN(len, uint8_t(16)));
    }
}

/*
  flight-module key (Annexure E 4.i: generated on the FM). Created once
  from the hardware RNG and kept in StorageTypeCert, which is not exposed
  over MAVLink file access on this build.
 */
bool AP_TypeCert::save_keystore()
{
    keystore.crc = crc32_small(0, (const uint8_t *)&keystore, offsetof(ap_tc_keystore, crc));
    return storage.write_block(0, &keystore, sizeof(keystore));
}

bool AP_TypeCert::load_or_create_fm_key()
{
    static const uint8_t magic[8] = { 'D', 'T', 'L', 'F', 'M', 'K', '0', '1' };
    if (storage.read_block(&keystore, 0, sizeof(keystore)) &&
        memcmp(keystore.magic, magic, sizeof(magic)) == 0 &&
        keystore.crc == crc32_small(0, (const uint8_t *)&keystore, offsetof(ap_tc_keystore, crc))) {
        return true;
    }
    memset(&keystore, 0, sizeof(keystore));
    memcpy(keystore.magic, magic, sizeof(magic));
    bool have_random = hal.util->get_true_random_vals(keystore.seed, sizeof(keystore.seed), 200000);
#if CONFIG_HAL_BOARD == HAL_BOARD_SITL
    if (!have_random) {
        have_random = hal.util->get_random_vals(keystore.seed, sizeof(keystore.seed));
    }
#endif
    if (!have_random) {
        memset(&keystore, 0, sizeof(keystore));
        return false;
    }
    crypto_sign_public_key(keystore.public_key, keystore.seed);
    if (!save_keystore()) {
        return false;
    }
    fm_key_new = true;
    return true;
}

bool AP_TypeCert::fm_sign(const uint8_t *msg, size_t len, uint8_t sig[64]) const
{
    if (!fm_key_valid) {
        return false;
    }
    crypto_sign(sig, keystore.seed, keystore.public_key, msg, len);
    return true;
}

/*
  read and check the signed parameter bundle, if there is one
 */
void AP_TypeCert::load_param_bundle()
{
    bundle_state = BundleState::NONE;
    const int fd = AP::FS().open(AP_TC_PARAM_BUNDLE_PATH, O_RDONLY);
    if (fd == -1) {
        return;
    }
    static const uint8_t magic[8] = { 'D', 'T', 'L', 'P', 'R', 'M', '0', '1' };
    const uint32_t max_len = sizeof(ap_tc_param_header) + AP_TC_PARAM_MAX_ENTRIES*sizeof(ap_tc_param_entry) + 64;
    uint8_t *buf = (uint8_t *)malloc(max_len + 1);
    if (buf == nullptr) {
        AP::FS().close(fd);
        bundle_state = BundleState::BAD_FORMAT;
        return;
    }
    const int32_t n = AP::FS().read(fd, buf, max_len + 1);
    AP::FS().close(fd);

    bundle_state = BundleState::BAD_FORMAT;
    if (n >= int32_t(sizeof(ap_tc_param_header) + 64)) {
        memcpy(&bundle_hdr, buf, sizeof(bundle_hdr));
        const uint32_t expected = sizeof(ap_tc_param_header) + bundle_hdr.count*sizeof(ap_tc_param_entry) + 64;
        if (memcmp(bundle_hdr.magic, magic, sizeof(magic)) == 0 &&
            bundle_hdr.count <= AP_TC_PARAM_MAX_ENTRIES &&
            uint32_t(n) == expected) {
            const uint32_t signed_len = expected - 64;
            uint8_t uid[16];
            get_uid(uid);
            const uint8_t zero_uid[16] {};
            if (!verify_oem_signature(buf, signed_len, &buf[signed_len])) {
                bundle_state = BundleState::BAD_SIGNATURE;
            } else if (memcmp(bundle_hdr.uid, zero_uid, 16) != 0 &&
                       memcmp(bundle_hdr.uid, uid, 16) != 0) {
                bundle_state = BundleState::WRONG_UNIT;
            } else if (fm_key_valid && bundle_hdr.seq < keystore.last_param_seq) {
                bundle_state = BundleState::ROLLBACK;
            } else {
                bundle_entries = NEW_NOTHROW ap_tc_param_entry[MAX(bundle_hdr.count, uint16_t(1))];
                if (bundle_entries != nullptr) {
                    memcpy(bundle_entries, &buf[sizeof(ap_tc_param_header)],
                           bundle_hdr.count*sizeof(ap_tc_param_entry));
                    bundle_state = BundleState::APPLIED;
                }
            }
        }
    }
    free(buf);
}

/*
  apply the bundle. Run twice: right after parameter load, and again
  after vehicle init when dynamically allocated objects (motors,
  controllers) exist. Only compliance (@READONLY) parameters may be
  changed; the values are not saved, so removing the bundle returns the
  UAS to the certified firmware defaults.
 */
bool AP_TypeCert::apply_param_bundle(bool final_pass)
{
    if (bundle_state != BundleState::APPLIED || bundle_entries == nullptr) {
        return true;
    }
    bool all_ok = true;
    for (uint16_t i = 0; i < bundle_hdr.count; i++) {
        char name[AP_MAX_NAME_SIZE+1] {};
        memcpy(name, bundle_entries[i].name, MIN(sizeof(bundle_entries[i].name), size_t(AP_MAX_NAME_SIZE)));
        enum ap_var_type ptype;
        AP_Param *vp = AP_Param::find(name, &ptype);
        if (vp == nullptr) {
            if (final_pass) {
                all_ok = false;
            }
            continue;
        }
        if (!vp->is_read_only()) {
            all_ok = false;
            continue;
        }
        vp->set_float(bundle_entries[i].value, ptype);
    }
    if (final_pass && !all_ok) {
        bundle_state = BundleState::BAD_PARAMETER;
    }
    return all_ok;
}

const char *AP_TypeCert::bundle_state_string() const
{
    switch (bundle_state) {
    case BundleState::NONE:
        return "none";
    case BundleState::APPLIED:
        return "applied";
    case BundleState::BAD_FORMAT:
        return "rejected: format";
    case BundleState::BAD_SIGNATURE:
        return "rejected: signature";
    case BundleState::WRONG_UNIT:
        return "rejected: other unit";
    case BundleState::ROLLBACK:
        return "rejected: older sequence";
    case BundleState::BAD_PARAMETER:
        return "rejected: parameter";
    }
    return "?";
}

void AP_TypeCert::early_init()
{
    fm_key_valid = load_or_create_fm_key();
    load_param_bundle();
    apply_param_bundle(false);
    load_pairing();
}

void AP_TypeCert::init()
{
    // second pass for parameters of objects allocated during vehicle init
    apply_param_bundle(true);

    code_hash_valid = compute_code_hash();
    const bool data_ok = compute_data_hash();

    struct ap_tc_manifest m;
    const bool manifest_ok = read_manifest(m);
    const uint8_t *registered_data = m.data_sha256;
    if (bundle_state == BundleState::APPLIED) {
        // a valid signed bundle carries the registered data checksum
        registered_data = bundle_hdr.data_sha256;
    }

    if (!fm_key_valid) {
        result = PostResult::FAIL_FM_KEY;
    } else if (!data_ok) {
        result = PostResult::FAIL_DATA_READ;
    } else if (bundle_state != BundleState::NONE && bundle_state != BundleState::APPLIED) {
        result = PostResult::FAIL_PARAM_BUNDLE;
    } else if (!manifest_ok) {
        result = PostResult::FAIL_NO_MANIFEST;
    } else if (!verify_oem_signature(((const uint8_t *)&m) + 8,
                                     offsetof(ap_tc_manifest, signature) - 8,
                                     m.signature)) {
        result = PostResult::FAIL_MANIFEST_SIGNATURE;
    } else if (!code_hash_valid || memcmp(m.code_sha256, code_hash, sizeof(code_hash)) != 0) {
        result = PostResult::FAIL_CODE_CHECKSUM;
    } else if (memcmp(registered_data, data_hash, sizeof(data_hash)) != 0) {
        result = PostResult::FAIL_DATA_CHECKSUM;
    } else {
        result = PostResult::PASS;
    }

    // record a newly applied parameter bundle (Clause 7.1 c ii)
    if (bundle_state == BundleState::APPLIED && result == PostResult::PASS &&
        bundle_hdr.seq > keystore.last_param_seq) {
        keystore.last_param_seq = bundle_hdr.seq;
        bundle_seq_new = save_keystore();
    }

    // record a newly applied pairing file
    if (pair_state == PairState::OK && result == PostResult::PASS &&
        pair_hdr.seq > state2.last_pair_seq) {
        state2.last_pair_seq = pair_hdr.seq;
        pair_seq_new = save_state2();
    }

    // record a firmware change since the previous boot
    if (code_hash_valid) {
        cur_fw_id = (uint32_t(code_hash[0]) << 24) | (uint32_t(code_hash[1]) << 16) |
                    (uint32_t(code_hash[2]) << 8) | uint32_t(code_hash[3]);
        prev_fw_id = uint32_t(_last_fw_id.get());
        if (prev_fw_id != cur_fw_id) {
            fw_changed = true;
            _last_fw_id.set_and_save(int32_t(cur_fw_id));
        }
    }

    DEV_PRINTF("TC POST %s (%u locked params)\n", post_result_string(), unsigned(num_locked_params));
}

void AP_TypeCert::update()
{
    if (fw_changed && !fw_change_announced && gcs().num_gcs() > 0) {
        fw_change_announced = true;
        GCS_SEND_TEXT(MAV_SEVERITY_NOTICE, "TC firmware changed %08lx -> %08lx",
                      (unsigned long)prev_fw_id, (unsigned long)cur_fw_id);
    }
    if (reannounce_can_nodes) {
        reannounce_can_nodes = false;
        WITH_SEMAPHORE(can_sem);
        for (uint8_t i=0; i<num_can_nodes; i++) {
            can_nodes[i].announced = false;
        }
    }
    announce_can_nodes();
}

const char *AP_TypeCert::post_result_string() const
{
    switch (result) {
    case PostResult::NOT_RUN:
        return "NOT RUN";
    case PostResult::PASS:
        return "PASS";
    case PostResult::FAIL_NO_MANIFEST:
        return "FAIL no registered checksums";
    case PostResult::FAIL_MANIFEST_SIGNATURE:
        return "FAIL checksum signature";
    case PostResult::FAIL_CODE_CHECKSUM:
        return "FAIL code checksum";
    case PostResult::FAIL_DATA_CHECKSUM:
        return "FAIL data checksum";
    case PostResult::FAIL_DATA_READ:
        return "FAIL reading parameters";
    case PostResult::FAIL_FM_KEY:
        return "FAIL flight module key";
    case PostResult::FAIL_PARAM_BUNDLE:
        return "FAIL parameter bundle";
    }
    return "FAIL";
}

bool AP_TypeCert::arming_check(char *buf, uint8_t buflen) const
{
    if (result != PostResult::PASS) {
        hal.util->snprintf(buf, buflen, "TC POST %s", post_result_string());
        return false;
    }
    return true;
}

bool AP_TypeCert::get_log_line(uint8_t idx, char *buf, uint8_t buflen) const
{
    char hex[AP_TypeCert_SHA256::DIGEST_LEN*2+1];
    switch (idx) {
    case 0:
        hal.util->snprintf(buf, buflen, "TC POST %s", post_result_string());
        return true;
    case 1:
    case 2:
        if (!code_hash_valid) {
            hal.util->snprintf(buf, buflen, "TC CODE%u n/a", unsigned(idx));
            return true;
        }
        to_hex(&code_hash[(idx-1)*16], 16, hex);
        hal.util->snprintf(buf, buflen, "TC CODE%u %s", unsigned(idx), hex);
        return true;
    case 3:
    case 4:
        to_hex(&data_hash[(idx-3)*16], 16, hex);
        hal.util->snprintf(buf, buflen, "TC DATA%u %s", unsigned(idx-2), hex);
        return true;
    case 5:
        if (fw_changed) {
            hal.util->snprintf(buf, buflen, "TC firmware changed %08lx -> %08lx",
                               (unsigned long)prev_fw_id, (unsigned long)cur_fw_id);
        } else {
            hal.util->snprintf(buf, buflen, "TC firmware unchanged %08lx", (unsigned long)cur_fw_id);
        }
        return true;
    case 6:
    case 7:
        if (!fm_key_valid) {
            hal.util->snprintf(buf, buflen, "TC FMKEY%u n/a", unsigned(idx-5));
            return true;
        }
        to_hex(&keystore.public_key[(idx-6)*16], 16, hex);
        hal.util->snprintf(buf, buflen, "TC FMKEY%u %s%s", unsigned(idx-5), hex,
                           (idx == 7 && fm_key_new) ? " NEW" : "");
        return true;
    case 8:
        if (bundle_state == BundleState::NONE) {
            hal.util->snprintf(buf, buflen, "TC PARAM none (firmware defaults)");
        } else {
            hal.util->snprintf(buf, buflen, "TC PARAM seq %lu %s%s",
                               (unsigned long)bundle_hdr.seq, bundle_state_string(),
                               bundle_seq_new ? " (new)" : "");
        }
        return true;
    case 9:
        if (pair_state == PairState::NONE) {
            hal.util->snprintf(buf, buflen, "TC PAIR file missing");
        } else {
            hal.util->snprintf(buf, buflen, "TC PAIR seq %lu %s, %u parts%s",
                               (unsigned long)pair_hdr.seq, pair_state_string(),
                               unsigned(pair_state == PairState::OK ? pair_hdr.count : 0),
                               pair_seq_new ? " (new)" : "");
        }
        return true;
    default:
        return false;
    }
}

void AP_TypeCert::send_banner(GCS_MAVLINK &link) const
{
    char line[60];
    for (uint8_t i = 0; get_log_line(i, line, sizeof(line)); i++) {
        link.send_text(result == PostResult::PASS || i > 0 ? MAV_SEVERITY_INFO : MAV_SEVERITY_CRITICAL,
                       "%s", line);
    }
    // send the DroneCAN parts again from the main loop
    reannounce_can_nodes = true;
}

namespace AP {
AP_TypeCert *typecert()
{
    return AP_TypeCert::get_singleton();
}
};

#endif // AP_TYPECERT_ENABLED
