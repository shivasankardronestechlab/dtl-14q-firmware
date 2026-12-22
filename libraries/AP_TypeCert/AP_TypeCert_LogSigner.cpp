#include "AP_TypeCert_LogSigner.h"

#if AP_TYPECERT_ENABLED

#include "AP_TypeCert.h"
#include <AP_HAL/AP_HAL.h>
#include <AP_Filesystem/AP_Filesystem.h>
#include <stdio.h>
#include <string.h>

extern const AP_HAL::HAL &hal;

void AP_TypeCert_LogSigner::begin(const char *log_path)
{
    if (active && close_pending) {
        // sign the previous log before starting the new one
        write_signature(true);
    }
    active = false;
    close_pending = false;
    if (log_path == nullptr) {
        return;
    }
    const size_t len = strlen(log_path);
    if (len < 4 || len >= sizeof(sig_path) || strcmp(&log_path[len-4], ".BIN") != 0) {
        return;
    }
    memcpy(sig_path, log_path, len+1);
    memcpy(&sig_path[len-4], ".SIG", 4);
    const char *base = strrchr(log_path, '/');
    base = (base == nullptr) ? log_path : base + 1;
    memset(log_name, 0, sizeof(log_name));
    strncpy(log_name, base, sizeof(log_name)-1);
    sha.reset();
    bytes = 0;
    bytes_at_last_sig = 0;
    last_sig_ms = AP_HAL::millis();
    active = true;
}

void AP_TypeCert_LogSigner::add(const uint8_t *data, uint32_t len)
{
    if (!active || len == 0) {
        return;
    }
    sha.update(data, len);
    bytes += len;
}

void AP_TypeCert_LogSigner::periodic()
{
    if (!active) {
        return;
    }
    if (close_pending) {
        write_signature(true);
        active = false;
        close_pending = false;
        return;
    }
    const uint32_t now = AP_HAL::millis();
    if (bytes != bytes_at_last_sig && now - last_sig_ms >= AP_TC_LOGSIGN_INTERVAL_MS) {
        write_signature(false);
    }
}

static void hexstr(const uint8_t *d, uint8_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";
    for (uint8_t i = 0; i < len; i++) {
        out[i*2] = hexchars[d[i] >> 4];
        out[i*2+1] = hexchars[d[i] & 0x0f];
    }
    out[len*2] = 0;
}

void AP_TypeCert_LogSigner::write_signature(bool final)
{
    last_sig_ms = AP_HAL::millis();
    bytes_at_last_sig = bytes;

    AP_TypeCert *tc = AP::typecert();
    if (tc == nullptr || !tc->fm_key_ready()) {
        return;
    }

    // digest of the bytes so far, without disturbing the running hash
    AP_TypeCert_SHA256 copy = sha;
    uint8_t digest[32];
    copy.final(digest);

    uint8_t uid[16];
    tc->get_uid(uid);

    uint8_t msg[113];
    uint8_t *p = msg;
    memcpy(p, "DTLLOG01", 8); p += 8;
    memset(p, 0, 16);
    memcpy(p, log_name, strnlen(log_name, 16)); p += 16;
    for (uint8_t i = 0; i < 8; i++) {
        *p++ = uint8_t(bytes >> (8*i));
    }
    memcpy(p, digest, 32); p += 32;
    memcpy(p, uid, 16); p += 16;
    memcpy(p, tc->fm_public_key(), 32); p += 32;
    *p++ = final ? 1 : 0;

    uint8_t sig[64];
    if (!tc->fm_sign(msg, sizeof(msg), sig)) {
        return;
    }

    char h_digest[65], h_uid[33], h_key[65], h_sig[129];
    hexstr(digest, 32, h_digest);
    hexstr(uid, 16, h_uid);
    hexstr(tc->fm_public_key(), 32, h_key);
    hexstr(sig, 64, h_sig);

    char text[420];
    const int n = hal.util->snprintf(text, sizeof(text),
                                     "DTL-LOGSIG 1\n"
                                     "file %s\n"
                                     "bytes %llu\n"
                                     "sha256 %s\n"
                                     "uid %s\n"
                                     "fmkey %s\n"
                                     "final %u\n"
                                     "sig %s\n",
                                     log_name, (unsigned long long)bytes, h_digest,
                                     h_uid, h_key, final ? 1U : 0U, h_sig);
    if (n <= 0 || n >= int(sizeof(text))) {
        return;
    }
    // write to a temporary name and rename, so a power loss never leaves
    // a half-written signature file
    char tmp_path[sizeof(sig_path)+1];
    hal.util->snprintf(tmp_path, sizeof(tmp_path), "%s", sig_path);
    tmp_path[strlen(tmp_path)-1] = '_';
    const int fd = AP::FS().open(tmp_path, O_WRONLY|O_CREAT|O_TRUNC);
    if (fd == -1) {
        return;
    }
    const bool ok = AP::FS().write(fd, text, n) == n;
    AP::FS().fsync(fd);
    AP::FS().close(fd);
    if (ok) {
        AP::FS().unlink(sig_path);
        AP::FS().rename(tmp_path, sig_path);
    }
}

#endif // AP_TYPECERT_ENABLED
