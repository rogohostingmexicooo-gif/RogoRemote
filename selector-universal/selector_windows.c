#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0601

#include <windows.h>
#include "selector_policy.h"
#include "payload_windows.h"

typedef LONG (WINAPI *rogo_version_fn)(
    OSVERSIONINFOEXW *
);

typedef BOOL (WINAPI *rogo_wow64_fn)(
    HANDLE,
    USHORT *,
    USHORT *
);

static enum rogo_arch detect_arch(void)
{
    HMODULE kernel;
    rogo_wow64_fn fn;
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    SYSTEM_INFO info;

    kernel = GetModuleHandleW(L"kernel32.dll");

    if (!kernel)
        return ROGO_UNKNOWN;

    fn = (rogo_wow64_fn)
        GetProcAddress(kernel, "IsWow64Process2");

    if (fn) {
        if (!fn(GetCurrentProcess(),
                &process_machine,
                &native_machine))
            return ROGO_UNKNOWN;

        switch (native_machine) {
            case 0x014c:
                return ROGO_X86;

            case 0x8664:
                return ROGO_X64;

            case 0xaa64:
                return ROGO_ARM64;

            default:
                return ROGO_UNKNOWN;
        }
    }

    ZeroMemory(&info, sizeof(info));
    GetNativeSystemInfo(&info);

    switch (info.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_INTEL:
            return ROGO_X86;

        case PROCESSOR_ARCHITECTURE_AMD64:
            return ROGO_X64;

        case 12:
            return ROGO_ARM64;

        default:
            return ROGO_UNKNOWN;
    }
}

static BOOL detect_version(OSVERSIONINFOEXW *v)
{
    HMODULE module;
    rogo_version_fn fn;

    ZeroMemory(v, sizeof(*v));
    v->dwOSVersionInfoSize = sizeof(*v);

    module = GetModuleHandleW(L"ntdll.dll");

    if (!module)
        return FALSE;

    fn = (rogo_version_fn)
        GetProcAddress(module, "RtlGetVersion");

    if (!fn)
        return FALSE;

    return fn(v) == 0;
}

int WINAPI wWinMain(
    HINSTANCE instance,
    HINSTANCE previous,
    PWSTR command,
    int show
) {
    OSVERSIONINFOEXW version;
    enum rogo_arch arch;
    enum rogo_engine engine;
    const wchar_t *message;

    (void)instance;
    (void)previous;
    (void)command;
    (void)show;

    if (!detect_version(&version)) {
        MessageBoxW(
            NULL,
            L"No se pudo identificar Windows.",
            L"RogoRemote",
            MB_OK | MB_ICONERROR
        );
        return 1;
    }

    arch = detect_arch();

    engine = rogo_select(
        version.dwMajorVersion,
        version.dwMinorVersion,
        version.dwBuildNumber,
        version.wServicePackMajor,
        arch,
        version.wProductType
    );

    switch (engine) {
        case ROGO_PILOT_X64:
        case ROGO_PILOT_X86: {
            DWORD exit_code = 0;
            enum rogo_payload_result result = rogo_run_embedded(
                instance, engine, &exit_code);
            if (result != ROGO_PAYLOAD_OK) {
                MessageBoxW(NULL,
                    L"No se pudo iniciar RogoRemote. "
                    L"Comprueba la integridad del archivo y contacta con el soporte.",
                    L"RogoRemote", MB_OK | MB_ICONERROR);
                return 3;
            }
            return (int)exit_code;
        }
        case ROGO_PENDING_LEGACY_X86:
            message = L"Windows antiguo detectado. "
                      L"Esta version requiere pruebas adicionales de compatibilidad.";
            break;
        case ROGO_PENDING_ARM64:
            message = L"Windows ARM64 detectado. Compatibilidad pendiente de validar.";
            break;
        case ROGO_PENDING_UNKNOWN_OS:
            message = L"Version de Windows no validada.";
            break;
        default:
            message = L"Sistema operativo no compatible.";
            break;
    }

    MessageBoxW(NULL, message, L"RogoRemote", MB_OK | MB_ICONINFORMATION);
    return 2;
}
