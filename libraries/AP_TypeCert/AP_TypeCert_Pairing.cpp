/*
  AP_TypeCert hardware pairing and GCS pairing key checks (FW-05).

  The DroneCAN parts that belong to a unit (the two F9P GPS units and the
  battery monitor) are listed by their hardware unique IDs in a pairing
  file signed with the manufacturer key and bound to the FC's own unique
  ID. Arming is refused when a paired part is missing, when a DroneCAN
  part that is not in the file is on the bus, or when the file is
  missing or invalid. Every DroneCAN part seen is reported to the GCS
  with its unique ID, which is how the factory collects the IDs for the
  pairing file.

  The GCS is paired through MAVLink2 signing: arming is refused until a
  signing key is stored (see also GCS_Signing.cpp, where on this build
  the key can only be set over USB and signing can not be switched off).
 */

#include "AP_TypeCert.h"

#if AP_TYPECERT_ENABLED

#include <AP_HAL/AP_HAL.h>
#include <AP_Math/AP_Math.h>
#include <GCS_MAVLink/GCS.h>
#include <AP_Filesystem/AP_Filesystem.h>
#include <string.h>

extern const AP_HAL::HAL &hal;

static const uint8_t state2_magic[4] = { 'D', 'T', 'S', '2' };

bool AP_TypeCert::load_state2()
{
    if (storage.read_block(&state2, AP_TC_STATE2_OFFSET, sizeof(state2)) &&
        memcmp(state2.magic, state2_magic, sizeof(state2_magic)) == 0 &&
        state2.crc == crc32_small(0, (const uint8_t *)&state2, offsetof(ap_tc_state2, crc))) {
        return true;
    }
    memset(&state2, 0, sizeof(state2));
    memcpy(state2.magic, state2_magic, sizeof(state2_magic));
    return false;
}

bool AP_TypeCert::save_state2()
{
    state2.crc = crc32_small(0, (const uint8_t *)&state2, offsetof(ap_tc_state2, crc));
    return storage.write_block(AP_TC_STATE2_OFFSET, &state2, sizeof(state2));
}

void AP_TypeCert::load_pairing()
{
    load_state2();
    pair_state = PairState::NONE;
    const int fd = AP::FS().open(AP_TC_PAIRING_PATH, O_RDONLY);
    if (fd == -1) {
        return;
    }
    static const uint8_t magic[8] = { 'D', 'T', 'L', 'P', 'A', 'I', 'R', '1' };
    const uint32_t max_len = sizeof(ap_tc_pair_header) + AP_TC_PAIR_MAX_ENTRIES*sizeof(ap_tc_pair_entry) + 64;
    uint8_t buf[max_len + 1];
    const int32_t n = AP::FS().read(fd, buf, sizeof(buf));
    AP::FS().close(fd);

    pair_state = PairState::BAD_FORMAT;
    if (n < int32_t(sizeof(ap_tc_pair_header) + 64)) {
        return;
    }
    memcpy(&pair_hdr, buf, sizeof(pair_hdr));
    const uint32_t expected = sizeof(ap_tc_pair_header) + pair_hdr.count*sizeof(ap_tc_pair_entry) + 64;
    if (memcmp(pair_hdr.magic, magic, sizeof(magic)) != 0 ||
        pair_hdr.count > AP_TC_PAIR_MAX_ENTRIES ||
        uint32_t(n) != expected) {
        return;
    }
    const uint32_t signed_len = expected - 64;
    uint8_t uid[16];
    get_uid(uid);
    if (!verify_oem_signature(buf, signed_len, &buf[signed_len])) {
        pair_state = PairState::BAD_SIGNATURE;
    } else if (memcmp(pair_hdr.uid, uid, 16) != 0) {
        // a pairing file is always for one unit
        pair_state = PairState::WRONG_UNIT;
    } else if (pair_hdr.seq < state2.last_pair_seq) {
        pair_state = PairState::ROLLBACK;
    } else {
        memcpy(pair_entries, &buf[sizeof(ap_tc_pair_header)], pair_hdr.count*sizeof(ap_tc_pair_entry));
        for (uint8_t i=0; i<pair_hdr.count; i++) {
            pair_entries[i].role[sizeof(pair_entries[i].role)-1] = 0;
        }
        pair_state = PairState::OK;
    }
}

const char *AP_TypeCert::pair_state_string() const
{
    switch (pair_state) {
    case PairState::NONE:
        return "missing";
    case PairState::OK:
        return "ok";
    case PairState::BAD_FORMAT:
        return "rejected: format";
    case PairState::BAD_SIGNATURE:
        return "rejected: signature";
    case PairState::WRONG_UNIT:
        return "rejected: other unit";
    case PairState::ROLLBACK:
        return "rejected: older than applied";
    }
    return "rejected";
}

/*
  called from the DroneCAN thread for every GetNodeInfo response
 */
void AP_TypeCert::can_node_info(uint8_t driver, uint8_t node_id, const uint8_t uid[16], const char *name)
{
    WITH_SEMAPHORE(can_sem);
    for (uint8_t i=0; i<num_can_nodes; i++) {
        if (memcmp(can_nodes[i].uid, uid, 16) == 0) {
            can_nodes[i].node_id = node_id;
            can_nodes[i].driver = driver;
            return;
        }
    }
    if (num_can_nodes >= ARRAY_SIZE(can_nodes)) {
        can_nodes_overflow = true;
        return;
    }
    struct can_node &n = can_nodes[num_can_nodes];
    memcpy(n.uid, uid, 16);
    strncpy(n.name, name, sizeof(n.name)-1);
    n.name[sizeof(n.name)-1] = 0;
    n.node_id = node_id;
    n.driver = driver;
    n.pair_idx = -1;
    if (pair_state == PairState::OK) {
        for (uint8_t j=0; j<pair_hdr.count; j++) {
            if (memcmp(pair_entries[j].uid, uid, 16) == 0) {
                n.pair_idx = j;
                break;
            }
        }
    }
    n.announced = false;
    num_can_nodes++;
}

/*
  report newly seen DroneCAN parts with their unique IDs (main thread)
 */
void AP_TypeCert::announce_can_nodes()
{
    WITH_SEMAPHORE(can_sem);
    for (uint8_t i=0; i<num_can_nodes; i++) {
        struct can_node &n = can_nodes[i];
        if (n.announced) {
            continue;
        }
        n.announced = true;
        char hex[33];
        to_hex(n.uid, 16, hex);
        GCS_SEND_TEXT(n.pair_idx < 0 ? MAV_SEVERITY_WARNING : MAV_SEVERITY_INFO,
                      "TC n%u %s %s", unsigned(n.node_id), hex,
                      n.pair_idx < 0 ? "unpaired" : pair_entries[n.pair_idx].role);
        GCS_SEND_TEXT(MAV_SEVERITY_INFO, "TC n%u is %s", unsigned(n.node_id), n.name);
    }
}

bool AP_TypeCert::pairing_check(char *buf, uint8_t buflen) const
{
    if (pair_state != PairState::OK) {
        hal.util->snprintf(buf, buflen, "TC pairing file %s", pair_state_string());
        return false;
    }
    WITH_SEMAPHORE(can_sem);
    if (can_nodes_overflow) {
        hal.util->snprintf(buf, buflen, "TC too many CAN parts");
        return false;
    }
    for (uint8_t i=0; i<num_can_nodes; i++) {
        if (can_nodes[i].pair_idx < 0) {
            hal.util->snprintf(buf, buflen, "TC unpaired CAN part n%u", unsigned(can_nodes[i].node_id));
            return false;
        }
    }
    for (uint8_t j=0; j<pair_hdr.count; j++) {
        bool found = false;
        for (uint8_t i=0; i<num_can_nodes; i++) {
            if (can_nodes[i].pair_idx == j) {
                found = true;
                break;
            }
        }
        if (!found) {
            hal.util->snprintf(buf, buflen, "TC paired part missing: %s", pair_entries[j].role);
            return false;
        }
    }
    return true;
}

bool AP_TypeCert::gcs_signing_check(char *buf, uint8_t buflen)
{
#if AP_MAVLINK_SIGNING_ENABLED
    if (!GCS_MAVLINK::signing_key_present()) {
        hal.util->snprintf(buf, buflen, "TC GCS pairing (signing) key not set");
        return false;
    }
    return true;
#else
    hal.util->snprintf(buf, buflen, "TC MAVLink signing not in firmware");
    return false;
#endif
}

#endif // AP_TYPECERT_ENABLED
