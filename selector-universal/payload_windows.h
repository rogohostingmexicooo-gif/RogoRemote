#ifndef ROGO_PAYLOAD_WINDOWS_H
#define ROGO_PAYLOAD_WINDOWS_H
#include <windows.h>
#include "selector_policy.h"

enum rogo_payload_result {
    ROGO_PAYLOAD_OK = 0,
    ROGO_PAYLOAD_INVALID = 1,
    ROGO_PAYLOAD_IO = 2,
    ROGO_PAYLOAD_LAUNCH = 3
};

/* No network, no elevation, no service, no credential access. */
enum rogo_payload_result rogo_run_embedded(
    HMODULE module, enum rogo_engine engine, DWORD *exit_code);

#ifdef ROGO_TEST
/* Linked only into the isolated test harness, never the release selector. */
BOOL rogo_test_validate(HMODULE module, enum rogo_engine engine);
BOOL rogo_test_bad_digest(HMODULE module, enum rogo_engine engine);
BOOL rogo_test_wrong_arch(HMODULE module, enum rogo_engine engine);
#endif
#endif
