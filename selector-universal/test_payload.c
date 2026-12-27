#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include "payload_windows.h"

#define CHECK(condition) do { \
    if (!(condition)) { fprintf(stderr, "FAILED line %d\n", __LINE__); return 1; } \
    printf("OK: %s\n", #condition); \
} while (0)

int main(void)
{
    HMODULE module = GetModuleHandleW(NULL);
    DWORD code = 0;
    CHECK(module != NULL);
    CHECK(rogo_test_validate(module, ROGO_PILOT_X86));
    CHECK(rogo_test_validate(module, ROGO_PILOT_X64));
    CHECK(rogo_test_bad_digest(module, ROGO_PILOT_X86));
    CHECK(rogo_test_bad_digest(module, ROGO_PILOT_X64));
    CHECK(rogo_test_wrong_arch(module, ROGO_PILOT_X86));
    CHECK(rogo_test_wrong_arch(module, ROGO_PILOT_X64));
    CHECK(rogo_run_embedded(module, ROGO_PENDING_LEGACY_X86, &code) == ROGO_PAYLOAD_INVALID);
    CHECK(rogo_run_embedded(module, ROGO_PENDING_ARM64, &code) == ROGO_PAYLOAD_INVALID);
    CHECK(rogo_run_embedded(module, ROGO_PILOT_X86, &code) == ROGO_PAYLOAD_OK);
    CHECK(code == 32);
    CHECK(rogo_run_embedded(module, ROGO_PILOT_X64, &code) == ROGO_PAYLOAD_OK);
    CHECK(code == 64);
    puts("UNIVERSAL_PAYLOAD_TESTS_OK");
    return 0;
}
