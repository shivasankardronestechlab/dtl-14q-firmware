#pragma once

/*
  AP_TypeCert: DGCA India type-certification layer for the DTL-14Q.

  Implements the power-on self-test (POST) of Certification Scheme for
  UAS Clause 7.1 a.ii / a.iii:

   - SHA-256 of the firmware code part, computed over the flashed image
   - SHA-256 of the firmware data part, computed over every compliance
     (@READONLY) parameter, sorted by name
   - comparison with the registered checksums held in a manifest that is
     embedded in the image and signed with the manufacturer's ed25519 key
     (the same keys the secure bootloader trusts)
   - the result is logged at the start of every log, reported to the GCS
     on connection, and a failed POST blocks arming (including forced
     arming)
   - a change of firmware since the previous boot is recorded

  The manifest is written into the image after the build by
  Tools/scripts/DTL/tc_manifest.py.

  Also:
   - a per-unit flight-module (FM) ed25519 key, generated on the FC from
     the hardware RNG and kept in a dedicated storage area that is not
     exposed over MAVLink file access (Annexure E, root of trust)
   - signing of flight logs with the FM key (see AP_TypeCert_LogSigner)
   - signed parameter bundles: the only way to change a compliance
     parameter (Clause 7.1 c), with replay protection

  Requirement IDs refer to the DTL-14Q firmware plan (FW-01 to FW-07).
 */

#include "AP_TypeCert_config.h"

#if AP_TYPECERT_ENABLED

#include <AP_HAL/AP_HAL.h>
#include <AP_Param/AP_Param.h>
#include <AP_Common/AP_Common.h>
#include "AP_TypeCert_SHA256.h"
#include <StorageManager/StorageManager.h>

class GCS_MAVLINK;

#define AP_TC_MANIFEST_FORMAT 1

/*
  registered checksum manifest, embedded in flash. Everything after the
  8 byte magic is zero in the raw build and filled in by tc_manifest.py.
  The signature covers bytes [8, 80): format, reserved, code and data hash.
 */
struct PACKED ap_tc_manifest {
    uint8_t magic[8];
    uint32_t format_version;
    uint32_t reserved;
    uint8_t code_sha256[32];
    uint8_t data_sha256[32];
    uint8_t signature[64];
};

/*
  flight-module key and persistent state, in StorageManager::StorageTypeCert
 */
struct PACKED ap_tc_keystore {
    uint8_t magic[8];          // "DTLFMK01"
    uint8_t seed[32];          // ed25519 private key (never leaves the FC)
    uint8_t public_key[32];
    uint32_t last_param_seq;   // highest parameter bundle sequence applied
    uint32_t crc;              // crc32 of all preceding bytes
};

/*
  signed parameter bundle, read from AP_TC_PARAM_BUNDLE_PATH at boot.
  Layout: header, count entries, 64 byte signature over everything before it.
  Produced by Tools/scripts/DTL/tc_param_bundle.py.
 */
struct PACKED ap_tc_param_header {
    uint8_t magic[8];          // "DTLPRM01"
    uint32_t seq;              // must not go backwards (replay protection)
    uint8_t uid[16];           // target FC unique ID, all zero for any unit
    uint8_t data_sha256[32];   // registered data checksum after applying
    uint16_t count;
};
struct PACKED ap_tc_param_entry {
    char name[16];
    float value;
};
#define AP_TC_PARAM_MAX_ENTRIES 64

/*
  signed hardware pairing file, read from AP_TC_PAIRING_PATH at boot.
  Lists the DroneCAN parts (GPS, battery monitor) that belong to this
  FC. Layout: header, count entries, 64 byte signature over everything
  before it. Produced by Tools/scripts/DTL/tc_pairing.py.
 */
struct PACKED ap_tc_pair_header {
    uint8_t magic[8];          // "DTLPAIR1"
    uint32_t seq;              // must not go backwards (replay protection)
    uint8_t uid[16];           // FC unique ID, must match this unit
    uint8_t count;
    uint8_t reserved[3];
};
struct PACKED ap_tc_pair_entry {
    uint8_t uid[16];           // DroneCAN hardware unique ID
    char role[16];             // e.g. "GPS1", "GPS2", "BATT"
};
#define AP_TC_PAIR_MAX_ENTRIES 8

/*
  second persistent record in the TC storage area, after the keystore
 */
struct PACKED ap_tc_state2 {
    uint8_t magic[4];          // "DTS2"
    uint32_t last_pair_seq;
    uint32_t crc;
};
#define AP_TC_STATE2_OFFSET 96

#ifndef AP_TC_PAIRING_PATH
#if CONFIG_HAL_BOARD == HAL_BOARD_SITL
#define AP_TC_PAIRING_PATH "TCPAIR.DAT"
#else
#define AP_TC_PAIRING_PATH "/APM/TCPAIR.DAT"
#endif
#endif

// number of DroneCAN nodes tracked for pairing
#define AP_TC_MAX_CAN_NODES 16

#ifndef AP_TC_PARAM_BUNDLE_PATH
#if CONFIG_HAL_BOARD == HAL_BOARD_SITL
#define AP_TC_PARAM_BUNDLE_PATH "TCPARAM.DAT"
#else
#define AP_TC_PARAM_BUNDLE_PATH "/APM/TCPARAM.DAT"
#endif
#endif

class AP_TypeCert {
public:
    AP_TypeCert();
    CLASS_NO_COPY(AP_TypeCert);

    static AP_TypeCert *get_singleton() { return _singleton; }

    static const struct AP_Param::GroupInfo var_info[];

    enum class PostResult : uint8_t {
        NOT_RUN = 0,
        PASS = 1,
        FAIL_NO_MANIFEST = 2,
        FAIL_MANIFEST_SIGNATURE = 3,
        FAIL_CODE_CHECKSUM = 4,
        FAIL_DATA_CHECKSUM = 5,
        FAIL_DATA_READ = 6,
        FAIL_FM_KEY = 7,
        FAIL_PARAM_BUNDLE = 8,
    };

    enum class BundleState : uint8_t {
        NONE = 0,          // no bundle file: firmware defaults apply
        APPLIED = 1,
        BAD_FORMAT = 2,
        BAD_SIGNATURE = 3,
        WRONG_UNIT = 4,
        ROLLBACK = 5,
        BAD_PARAMETER = 6,
    };

    // load the FM key and apply a signed parameter bundle. Call right
    // after parameters are loaded, before init()
    void early_init();

    // run the power-on self-test. Call once, after parameters are loaded
    void init();

    // 1Hz housekeeping
    void update();

    // arming checks: POST, hardware pairing, GCS pairing key. Each
    // returns true if arming may proceed and fills buf with the reason
    // otherwise
    bool arming_check(char *buf, uint8_t buflen) const;
    bool pairing_check(char *buf, uint8_t buflen) const;
    static bool gcs_signing_check(char *buf, uint8_t buflen);

    // send POST result and checksums to a newly connected GCS
    void send_banner(GCS_MAVLINK &link) const;

    // text lines written at the start of every log. Returns false when
    // idx is past the last line
    bool get_log_line(uint8_t idx, char *buf, uint8_t buflen) const;

    PostResult post_result() const { return result; }
    const char *post_result_string() const;

    const uint8_t *code_checksum() const { return code_hash; }
    const uint8_t *data_checksum() const { return data_hash; }

    // flight-module key
    bool fm_key_ready() const { return fm_key_valid; }
    const uint8_t *fm_public_key() const { return keystore.public_key; }
    bool fm_sign(const uint8_t *msg, size_t len, uint8_t sig[64]) const;
    // 16 byte FC unique ID (STM32 UID zero padded)
    void get_uid(uint8_t uid[16]) const;

    enum class PairState : uint8_t {
        NONE = 0,          // no pairing file
        OK = 1,
        BAD_FORMAT = 2,
        BAD_SIGNATURE = 3,
        WRONG_UNIT = 4,
        ROLLBACK = 5,
    };

    // called from the DroneCAN thread when a node reports its unique ID
    void can_node_info(uint8_t driver, uint8_t node_id, const uint8_t uid[16], const char *name);

private:
    static AP_TypeCert *_singleton;

    bool compute_code_hash();
    bool compute_data_hash();
    bool read_manifest(struct ap_tc_manifest &m) const;
    bool verify_oem_signature(const uint8_t *msg, size_t len, const uint8_t sig[64]) const;
    bool load_or_create_fm_key();
    bool save_keystore();
    void load_param_bundle();
    bool apply_param_bundle(bool final_pass);
    const char *bundle_state_string() const;
    void load_pairing();
    const char *pair_state_string() const;
    void announce_can_nodes();
    bool load_state2();
    bool save_state2();
    static void to_hex(const uint8_t *data, uint8_t len, char *out);

    // first 4 bytes of the code checksum seen on the previous boot,
    // used to record firmware changes (Clause 7.1 b iii)
    AP_Int32 _last_fw_id;

    uint8_t code_hash[AP_TypeCert_SHA256::DIGEST_LEN];
    uint8_t data_hash[AP_TypeCert_SHA256::DIGEST_LEN];
    bool code_hash_valid;
    PostResult result = PostResult::NOT_RUN;
    uint16_t num_locked_params;

    StorageAccess storage{StorageManager::StorageTypeCert};
    struct ap_tc_keystore keystore;
    bool fm_key_valid;
    bool fm_key_new;

    BundleState bundle_state;
    struct ap_tc_param_header bundle_hdr;
    struct ap_tc_param_entry *bundle_entries;
    bool bundle_seq_new;

    // hardware pairing (FW-05)
    struct ap_tc_state2 state2;
    PairState pair_state;
    struct ap_tc_pair_header pair_hdr;
    struct ap_tc_pair_entry pair_entries[AP_TC_PAIR_MAX_ENTRIES];
    bool pair_seq_new;
    struct can_node {
        uint8_t uid[16];
        char name[24];
        uint8_t node_id;
        uint8_t driver;
        int8_t pair_idx;       // index in pair_entries, -1 if unpaired
        bool announced;
    } can_nodes[AP_TC_MAX_CAN_NODES];
    uint8_t num_can_nodes;
    bool can_nodes_overflow;
    mutable HAL_Semaphore can_sem;
    mutable bool reannounce_can_nodes;

    bool fw_changed;
    uint32_t prev_fw_id;
    uint32_t cur_fw_id;
    bool fw_change_announced;
};

namespace AP {
    AP_TypeCert *typecert();
};

#endif // AP_TYPECERT_ENABLED
