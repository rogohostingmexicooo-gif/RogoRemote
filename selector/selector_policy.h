#ifndef ROGO_SELECTOR_POLICY_H
#define ROGO_SELECTOR_POLICY_H

enum rogo_arch {
    ROGO_UNKNOWN = 0,
    ROGO_X86 = 1,
    ROGO_X64 = 2,
    ROGO_ARM64 = 3
};

enum rogo_engine {
    ROGO_UNSUPPORTED = 0,
    ROGO_PENDING_LEGACY_X86 = 1,
    ROGO_PENDING_X86 = 2,
    ROGO_PILOT_X64 = 3,
    ROGO_PENDING_ARM64 = 4,
    ROGO_PENDING_UNKNOWN_OS = 5
};

static enum rogo_engine rogo_select(
    unsigned major,
    unsigned minor,
    unsigned build,
    unsigned sp,
    enum rogo_arch arch
) {
    if (arch != ROGO_X86 &&
        arch != ROGO_X64 &&
        arch != ROGO_ARM64)
        return ROGO_UNSUPPORTED;

    if (arch == ROGO_ARM64)
        return ROGO_PENDING_ARM64;

    if (major < 6 ||
        (major == 6 && minor < 1))
        return ROGO_UNSUPPORTED;

    if (major == 6 && minor == 1) {
        if (sp < 1)
            return ROGO_UNSUPPORTED;

        return ROGO_PENDING_LEGACY_X86;
    }

    if (major == 6 &&
        (minor == 2 || minor == 3))
        return ROGO_PENDING_LEGACY_X86;

    if (major == 10 && minor == 0) {
        if (build >= 22000 &&
            arch == ROGO_X86)
            return ROGO_UNSUPPORTED;

        if (arch == ROGO_X86)
            return ROGO_PENDING_X86;

        return ROGO_PILOT_X64;
    }

    return ROGO_PENDING_UNKNOWN_OS;
}

#endif
