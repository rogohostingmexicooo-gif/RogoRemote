#include <stdio.h>
#include <stdlib.h>
#include "selector_policy.h"

struct test_case {
    const char *name;
    unsigned major, minor, build, sp;
    enum rogo_arch arch;
    unsigned product_type;
    enum rogo_engine expected;
};

int main(void)
{
    const struct test_case cases[] = {
        {"XP",5,1,2600,3,ROGO_X86,1,ROGO_UNSUPPORTED},
        {"Vista",6,0,6002,2,ROGO_X86,1,ROGO_UNSUPPORTED},
        {"Win7 RTM",6,1,7600,0,ROGO_X86,1,ROGO_UNSUPPORTED},
        {"Win7 SP1 x86",6,1,7601,1,ROGO_X86,1,ROGO_PENDING_LEGACY_X86},
        {"Win7 SP1 x64",6,1,7601,1,ROGO_X64,1,ROGO_PENDING_LEGACY_X86},
        {"Win8 x86",6,2,9200,0,ROGO_X86,1,ROGO_PENDING_LEGACY_X86},
        {"Win8 x64",6,2,9200,0,ROGO_X64,1,ROGO_PENDING_LEGACY_X86},
        {"Win8.1 x86",6,3,9600,0,ROGO_X86,1,ROGO_PENDING_LEGACY_X86},
        {"Win8.1 x64",6,3,9600,0,ROGO_X64,1,ROGO_PENDING_LEGACY_X86},
        {"Win10 x86",10,0,19045,0,ROGO_X86,1,ROGO_PENDING_X86},
        {"Win10 x64",10,0,19045,0,ROGO_X64,1,ROGO_PILOT_X64},
        {"Win11 x64",10,0,26100,0,ROGO_X64,1,ROGO_PILOT_X64},
        {"Win11 ARM64",10,0,26100,0,ROGO_ARM64,1,ROGO_PENDING_ARM64},
        {"Unknown arch",10,0,26100,0,ROGO_UNKNOWN,1,ROGO_UNSUPPORTED},
        {"Future OS",12,0,30000,0,ROGO_X64,1,ROGO_PENDING_UNKNOWN_OS},
        {"Win11 x86",10,0,26100,0,ROGO_X86,1,ROGO_UNSUPPORTED},
        {"Win11 boundary",10,0,22000,0,ROGO_X64,1,ROGO_PILOT_X64},
        {"XP ARM64",5,1,2600,3,ROGO_ARM64,1,ROGO_UNSUPPORTED},
        {"Vista ARM64",6,0,6002,2,ROGO_ARM64,1,ROGO_UNSUPPORTED},
        {"Win7 ARM64",6,1,7601,1,ROGO_ARM64,1,ROGO_UNSUPPORTED},
        {"Server 2008 R2",6,1,7601,1,ROGO_X64,3,ROGO_UNSUPPORTED},
        {"Server 2022",10,0,20348,0,ROGO_X64,3,ROGO_UNSUPPORTED},
        {"Domain controller",10,0,26100,0,ROGO_X64,2,ROGO_UNSUPPORTED},
        {"Unknown product",10,0,26100,0,ROGO_X64,0,ROGO_UNSUPPORTED},
        {"Zero build",10,0,0,0,ROGO_X64,1,ROGO_UNSUPPORTED},
        {"Invalid Win10 build",10,0,9999,0,ROGO_X64,1,ROGO_UNSUPPORTED},
        {"Invalid Win7 build",6,1,7600,1,ROGO_X64,1,ROGO_UNSUPPORTED},
        {"Invalid Win8 build",6,2,9000,0,ROGO_X86,1,ROGO_UNSUPPORTED},
        {"Invalid Win10 SP",10,0,19045,1,ROGO_X64,1,ROGO_UNSUPPORTED},
        {"Future ARM64 OS",12,0,30000,0,ROGO_ARM64,1,ROGO_PENDING_UNKNOWN_OS}
    };

    size_t count = sizeof(cases) / sizeof(cases[0]);

    for (size_t i = 0; i < count; ++i) {
        const struct test_case *t = &cases[i];

        enum rogo_engine result = rogo_select(
            t->major, t->minor, t->build,
            t->sp, t->arch, t->product_type
        );

        if (result != t->expected) {
            fprintf(stderr, "%s: FAILED\n", t->name);
            return EXIT_FAILURE;
        }

        printf("%-22s OK\n", t->name);
    }

    printf("TOTAL TESTS: %zu\n", count);
    printf("NATIVE POLICY TESTS: PASSED\n");

    return EXIT_SUCCESS;
}
