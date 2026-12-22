#pragma once

/*
  Signed flight logs (DGCA Clause 7.1 checklist 4 i, plan item FW-07).

  Every byte written to a .BIN log is folded into a running SHA-256. A
  signature file (.SIG, same number as the log) is written next to it:
   - every AP_TC_LOGSIGN_INTERVAL_MS while logging, so a crash or power
     loss still leaves a signed prefix of the log
   - once more when the log is closed (marked "final 1")

  The signature is made with the per-unit flight-module key, so a log can
  be tied to the FC that wrote it, and any change to the signed part of
  the log is detected by Tools/scripts/DTL/tc_verify_log.py.

  Signed message (113 bytes):
     "DTLLOG01" | log file name, 16 bytes zero padded | byte count, u64 LE |
     SHA-256 of those bytes | FC unique ID, 16 bytes | FM public key, 32 bytes |
     final flag, 1 byte

  All methods except request_close() run in the logger IO thread.
 */

#include "AP_TypeCert_config.h"

#if AP_TYPECERT_ENABLED

#include "AP_TypeCert_SHA256.h"

#ifndef AP_TC_LOGSIGN_INTERVAL_MS
#define AP_TC_LOGSIGN_INTERVAL_MS 10000
#endif

class AP_TypeCert_LogSigner {
public:
    // a new log file was opened
    void begin(const char *log_path);
    // bytes were written to the log file
    void add(const uint8_t *data, uint32_t len);
    // called regularly from the IO thread
    void periodic();
    // the log is being closed. Safe from any thread; the final signature
    // is written by the next periodic() or begin()
    void request_close() { close_pending = true; }

private:
    void write_signature(bool final);

    AP_TypeCert_SHA256 sha;
    char sig_path[64];
    char log_name[17];
    uint64_t bytes;
    uint64_t bytes_at_last_sig;
    uint32_t last_sig_ms;
    bool active;
    volatile bool close_pending;
};

#endif // AP_TYPECERT_ENABLED
