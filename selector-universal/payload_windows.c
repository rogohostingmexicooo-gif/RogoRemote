#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <strsafe.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>
#include "payload_windows.h"
#include "payload_hashes.h"

#define ROGO_X86_RESOURCE 201
#define ROGO_X64_RESOURCE 202
#define ROGO_MAX_PAYLOAD (512UL * 1024UL * 1024UL)
#define ROGO_SHA_LEN 32
#define ROGO_IO_CHUNK 65536U

struct rogo_hash {
    BCRYPT_ALG_HANDLE alg;
    BCRYPT_HASH_HANDLE hash;
    PUCHAR object;
};

struct rogo_payload {
    const BYTE *bytes;
    DWORD size;
    USHORT machine;
    const BYTE *sha;
};

static void hash_close(struct rogo_hash *s)
{
    if (s->hash) BCryptDestroyHash(s->hash);
    if (s->object) HeapFree(GetProcessHeap(), 0, s->object);
    if (s->alg) BCryptCloseAlgorithmProvider(s->alg, 0);
    ZeroMemory(s, sizeof(*s));
}

static BOOL hash_open(struct rogo_hash *s)
{
    ULONG size = 0, got = 0;
    ZeroMemory(s, sizeof(*s));
    if (BCryptOpenAlgorithmProvider(&s->alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0)
        return FALSE;
    if (BCryptGetProperty(s->alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&size,
                          sizeof(size), &got, 0) < 0 || got != sizeof(size) || !size)
        return FALSE;
    s->object = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, size);
    if (!s->object) return FALSE;
    return BCryptCreateHash(s->alg, &s->hash, s->object, size, NULL, 0, 0) >= 0;
}

static BOOL hash_memory(const BYTE *data, DWORD size, BYTE out[ROGO_SHA_LEN])
{
    struct rogo_hash s;
    BOOL ok = hash_open(&s);
    if (ok) ok = BCryptHashData(s.hash, (PUCHAR)data, size, 0) >= 0;
    if (ok) ok = BCryptFinishHash(s.hash, out, ROGO_SHA_LEN, 0) >= 0;
    hash_close(&s);
    return ok;
}

static BOOL hash_file(HANDLE file, DWORD size, BYTE out[ROGO_SHA_LEN])
{
    struct rogo_hash s;
    BYTE buffer[ROGO_IO_CHUNK];
    DWORD remaining = size;
    BOOL ok = hash_open(&s);
    while (ok && remaining) {
        DWORD got = 0, want = remaining > sizeof(buffer) ? (DWORD)sizeof(buffer) : remaining;
        if (!ReadFile(file, buffer, want, &got, NULL) || !got || got > remaining) {
            ok = FALSE;
            break;
        }
        ok = BCryptHashData(s.hash, buffer, got, 0) >= 0;
        remaining -= got;
    }
    if (ok) ok = BCryptFinishHash(s.hash, out, ROGO_SHA_LEN, 0) >= 0;
    hash_close(&s);
    return ok;
}

static USHORT le16(const BYTE *p)
{
    return (USHORT)((USHORT)p[0] | ((USHORT)p[1] << 8));
}

static DWORD le32(const BYTE *p)
{
    return (DWORD)p[0] | ((DWORD)p[1] << 8) |
        ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}

static BOOL valid_pe(const BYTE *p, DWORD size, USHORT machine)
{
    DWORD off;
    USHORT magic, flags;
    if (!p || size < 512 || size > ROGO_MAX_PAYLOAD || le16(p) != 0x5a4d)
        return FALSE;
    off = le32(p + 60);
    if (off < 64 || off > size - 26 || le32(p + off) != 0x4550 ||
        le16(p + off + 4) != machine)
        return FALSE;
    magic = le16(p + off + 24);
    flags = le16(p + off + 22);
    if (!(flags & IMAGE_FILE_EXECUTABLE_IMAGE) || (flags & IMAGE_FILE_DLL))
        return FALSE;
    return (machine == IMAGE_FILE_MACHINE_I386 && magic == 0x10b) ||
           (machine == IMAGE_FILE_MACHINE_AMD64 && magic == 0x20b);
}

static BOOL load_payload(HMODULE module, enum rogo_engine engine, struct rogo_payload *p)
{
    WORD id;
    HRSRC resource;
    HGLOBAL loaded;
    ZeroMemory(p, sizeof(*p));
    if (engine == ROGO_PILOT_X86) {
        id = ROGO_X86_RESOURCE;
        p->machine = IMAGE_FILE_MACHINE_I386;
        p->sha = rogo_x86_sha256;
    } else if (engine == ROGO_PILOT_X64) {
        id = ROGO_X64_RESOURCE;
        p->machine = IMAGE_FILE_MACHINE_AMD64;
        p->sha = rogo_x64_sha256;
    } else return FALSE;
    resource = FindResourceW(module, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!resource) return FALSE;
    p->size = SizeofResource(module, resource);
    if (p->size < 512 || p->size > ROGO_MAX_PAYLOAD) return FALSE;
    loaded = LoadResource(module, resource);
    if (!loaded) return FALSE;
    p->bytes = (const BYTE *)LockResource(loaded);
    return p->bytes != NULL;
}

static BOOL validate_payload(const struct rogo_payload *p)
{
    BYTE actual[ROGO_SHA_LEN];
    return valid_pe(p->bytes, p->size, p->machine) &&
        hash_memory(p->bytes, p->size, actual) &&
        memcmp(actual, p->sha, ROGO_SHA_LEN) == 0;
}

/* Reject network paths, junctions and symlinks in the extraction parent. */
static BOOL trusted_parent(wchar_t *path)
{
    size_t n = wcslen(path);
    DWORD attributes;
    wchar_t root[4];
    if (n < 4 || n >= MAX_PATH - 65 || path[1] != L':' || path[2] != L'\\')
        return FALSE;
    root[0] = path[0]; root[1] = L':'; root[2] = L'\\'; root[3] = 0;
    if (GetDriveTypeW(root) != DRIVE_FIXED) return FALSE;
    for (size_t i = 3; i <= n; ++i) {
        if (path[i] != L'\\' && path[i] != 0) continue;
        wchar_t saved = path[i];
        path[i] = 0;
        attributes = GetFileAttributesW(path);
        path[i] = saved;
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            return FALSE;
    }
    return TRUE;
}

static BOOL private_descriptor(PSECURITY_DESCRIPTOR *sd)
{
    HANDLE token = NULL;
    DWORD size = 0;
    PTOKEN_USER user = NULL;
    LPWSTR sid = NULL;
    wchar_t sddl[1024];
    BOOL success = FALSE;
    *sd = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) goto done;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    if (!size || size > 65536) goto done;
    user = (PTOKEN_USER)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (!user || !GetTokenInformation(token, TokenUser, user, size, &size)) goto done;
    if (!ConvertSidToStringSidW(user->User.Sid, &sid)) goto done;
    if (FAILED(StringCchPrintfW(sddl, ARRAYSIZE(sddl),
        L"D:P(A;OICI;FA;;;%ls)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", sid)))
        goto done;
    success = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, sd, NULL);
done:
    if (sid) LocalFree(sid);
    if (user) HeapFree(GetProcessHeap(), 0, user);
    if (token) CloseHandle(token);
    return success;
}

static BOOL make_private_directory(wchar_t path[MAX_PATH])
{
    wchar_t parent[MAX_PATH], suffix[33];
    const wchar_t hex[] = L"0123456789abcdef";
    BYTE random[16];
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    BOOL ok = FALSE;
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL,
                                 SHGFP_TYPE_CURRENT, parent))
        || !trusted_parent(parent) || !private_descriptor(&sd))
        return FALSE;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        if (BCryptGenRandom(NULL, random, sizeof(random),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            break;
        for (size_t i = 0; i < sizeof(random); ++i) {
            suffix[i*2] = hex[random[i] >> 4];
            suffix[i*2+1] = hex[random[i] & 15];
        }
        suffix[32] = 0;
        if (FAILED(StringCchPrintfW(path, MAX_PATH, L"%ls\\RogoRemote-Universal-%ls",
                                    parent, suffix))) break;
        if (CreateDirectoryW(path, &sa)) { ok = TRUE; break; }
        if (GetLastError() != ERROR_ALREADY_EXISTS) break;
    }
    LocalFree(sd);
    return ok;
}

static BOOL write_payload(HANDLE file, const struct rogo_payload *p)
{
    DWORD offset = 0;
    while (offset < p->size) {
        DWORD written = 0;
        DWORD want = p->size - offset > ROGO_IO_CHUNK ? ROGO_IO_CHUNK : p->size - offset;
        if (!WriteFile(file, p->bytes + offset, want, &written, NULL)
            || !written || written > want)
            return FALSE;
        offset += written;
    }
    return FlushFileBuffers(file);
}

static BOOL check_extracted(HANDLE file, const struct rogo_payload *p)
{
    LARGE_INTEGER size;
    BY_HANDLE_FILE_INFORMATION info;
    BYTE sha[ROGO_SHA_LEN];
    return GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
        info.nNumberOfLinks == 1 && GetFileSizeEx(file, &size) &&
        size.QuadPart == p->size && hash_file(file, p->size, sha) &&
        memcmp(sha, p->sha, ROGO_SHA_LEN) == 0;
}

enum rogo_payload_result rogo_run_embedded(
    HMODULE module, enum rogo_engine engine, DWORD *exit_code)
{
    struct rogo_payload p;
    wchar_t directory[MAX_PATH], filename[MAX_PATH], command[MAX_PATH+4];
    HANDLE writer = INVALID_HANDLE_VALUE, reader = INVALID_HANDLE_VALUE;
    HANDLE dir_handle = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION dir_info;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    BOOL made_directory = FALSE, made_file = FALSE;
    enum rogo_payload_result result = ROGO_PAYLOAD_INVALID;
    if (!exit_code || !load_payload(module, engine, &p) || !validate_payload(&p))
        return result;
    *exit_code = 0;
    result = ROGO_PAYLOAD_IO;
    if (!make_private_directory(directory)) goto done;
    made_directory = TRUE;
    dir_handle = CreateFileW(directory, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (dir_handle == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(dir_handle, &dir_info) ||
        !(dir_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (dir_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        goto done;
    if (FAILED(StringCchPrintfW(filename, MAX_PATH, L"%ls\\RogoRemote.exe", directory))
        || FAILED(StringCchPrintfW(command, ARRAYSIZE(command), L"\"%ls\"", filename)))
        goto done;
    /* The random DACL-protected directory and CREATE_NEW prevent overwrites. */
    writer = CreateFileW(filename, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (writer == INVALID_HANDLE_VALUE) goto done;
    made_file = TRUE;
    if (!write_payload(writer, &p)) goto done;
    CloseHandle(writer); writer = INVALID_HANDLE_VALUE;
    /* Reopen by handle and keep other writers/deleters excluded until launch. */
    reader = CreateFileW(filename, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (reader == INVALID_HANDLE_VALUE || !check_extracted(reader, &p)) goto done;

    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    result = ROGO_PAYLOAD_LAUNCH;
    /* Use absolute application name; never shell, search PATH, or pass secrets. */
    if (!CreateProcessW(filename, command, NULL, NULL, FALSE, 0, NULL, directory, &si, &pi))
        goto done;
    CloseHandle(reader); reader = INVALID_HANDLE_VALUE;
    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, INFINITE) == WAIT_OBJECT_0
        && GetExitCodeProcess(pi.hProcess, exit_code))
        result = ROGO_PAYLOAD_OK;
    CloseHandle(pi.hProcess);
done:
    if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
    if (reader != INVALID_HANDLE_VALUE) CloseHandle(reader);
    /* Delete exactly this launcher's own temporary executable; never config. */
    if (made_file) DeleteFileW(filename);
    if (dir_handle != INVALID_HANDLE_VALUE) CloseHandle(dir_handle);
    if (made_directory) RemoveDirectoryW(directory);
    return result;
}

#ifdef ROGO_TEST
BOOL rogo_test_validate(HMODULE module, enum rogo_engine engine)
{
    struct rogo_payload p;
    return load_payload(module, engine, &p) && validate_payload(&p);
}
BOOL rogo_test_bad_digest(HMODULE module, enum rogo_engine engine)
{
    struct rogo_payload p;
    BYTE bad[32];
    if (!load_payload(module, engine, &p)) return FALSE;
    memcpy(bad, p.sha, sizeof(bad));
    bad[0] ^= 1;
    p.sha = bad;
    return !validate_payload(&p);
}
BOOL rogo_test_wrong_arch(HMODULE module, enum rogo_engine engine)
{
    struct rogo_payload p;
    if (!load_payload(module, engine, &p)) return FALSE;
    p.machine = p.machine == IMAGE_FILE_MACHINE_I386
        ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    return !validate_payload(&p);
}
#endif
