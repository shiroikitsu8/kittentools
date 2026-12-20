#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <MinHook.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "es1Hasp.h"
#include "log/log.h"

enum { ENTRY_COUNT = 7, MAX_PROLOGUE = 12 };

/* Each API function opens by pushing its trace string, "enter hasp_<name>\n".
 * The prologues are those of the library build shared by WMMT4 JP 1.10.18,
 * Dead Heat (US, revision 6273) and Maximum Heat 3D. */
typedef struct
{
    const char *name;
    size_t apiOffset;
    void *replacement;
    uint8_t prologue[MAX_PROLOGUE];
    size_t prologueLength;
} Entry;

static int traced_login(uint32_t feature, const void *vendorCode, uint32_t *handle)
{
    int status = es1_hasp_dongle_login(feature, vendorCode, handle);
    log_debug(plfBoot, "hasp_login(feature %#x) -> %d, handle %u", (unsigned)feature, status,
              handle ? (unsigned)*handle : 0);
    return status;
}

static int traced_logout(uint32_t handle)
{
    int status = es1_hasp_dongle_logout(handle);
    log_debug(plfBoot, "hasp_logout(handle %u) -> %d", (unsigned)handle, status);
    return status;
}

static int traced_encrypt(uint32_t handle, void *data, uint32_t length)
{
    int status = es1_hasp_dongle_encrypt(handle, data, length);
    log_debug(plfBoot, "hasp_encrypt(handle %u, %u bytes) -> %d", (unsigned)handle, (unsigned)length, status);
    return status;
}

static int traced_decrypt(uint32_t handle, void *data, uint32_t length)
{
    int status = es1_hasp_dongle_decrypt(handle, data, length);
    log_debug(plfBoot, "hasp_decrypt(handle %u, %u bytes) -> %d", (unsigned)handle, (unsigned)length, status);
    return status;
}

static int traced_read(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, void *data)
{
    int status = es1_hasp_dongle_read(handle, file, offset, length, data);
    log_debug(plfBoot, "hasp_read(handle %u, file %#x, offset %#x, %u bytes) -> %d", (unsigned)handle,
              (unsigned)file, (unsigned)offset, (unsigned)length, status);
    return status;
}

static int traced_write(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, const void *data)
{
    int status = es1_hasp_dongle_write(handle, file, offset, length, data);
    log_debug(plfBoot, "hasp_write(handle %u, file %#x, offset %#x, %u bytes) -> %d", (unsigned)handle,
              (unsigned)file, (unsigned)offset, (unsigned)length, status);
    return status;
}

static int traced_get_size(uint32_t handle, uint32_t file, uint32_t *size)
{
    int status = es1_hasp_dongle_get_size(handle, file, size);
    log_debug(plfBoot, "hasp_get_size(handle %u, file %#x) -> %d, size %u", (unsigned)handle, (unsigned)file,
              status, size && status == ES1_HASP_OK ? (unsigned)*size : 0);
    return status;
}

#define PROLOGUE_HANDLE_AT_20 {0x83, 0xec, 0x14, 0x56, 0x53, 0x8b, 0x74, 0x24, 0x20, 0x83, 0xc4, 0xf4}, 12
#define PROLOGUE_LENGTH_AT_28 {0x83, 0xec, 0x14, 0x56, 0x53, 0x8b, 0x74, 0x24, 0x28, 0x83, 0xc4, 0xf4}, 12
#define PROLOGUE_FILE_ACCESS {0x83, 0xec, 0x18, 0x53, 0x8b, 0x5c, 0x24, 0x20, 0x83, 0xc4, 0xf4}, 11

static const Entry entries[ENTRY_COUNT] = {
    {"login", offsetof(Es1HaspApi, login), traced_login, PROLOGUE_HANDLE_AT_20},
    {"logout", offsetof(Es1HaspApi, logout), traced_logout, PROLOGUE_HANDLE_AT_20},
    {"encrypt", offsetof(Es1HaspApi, encrypt), traced_encrypt, PROLOGUE_LENGTH_AT_28},
    {"decrypt", offsetof(Es1HaspApi, decrypt), traced_decrypt, PROLOGUE_LENGTH_AT_28},
    {"read", offsetof(Es1HaspApi, read), traced_read, PROLOGUE_FILE_ACCESS},
    {"write", offsetof(Es1HaspApi, write), traced_write, PROLOGUE_FILE_ACCESS},
    {"get_size", offsetof(Es1HaspApi, getSize), traced_get_size, PROLOGUE_FILE_ACCESS},
};

static uintptr_t entry_address(const Es1HaspApi *api, const Entry *entry)
{
    return *(const uintptr_t *)((const char *)api + entry->apiOffset);
}

static bool is_readable(uintptr_t address, size_t length)
{
    MEMORY_BASIC_INFORMATION mapping;
    return address && VirtualQuery((const void *)address, &mapping, sizeof(mapping)) &&
           mapping.State == MEM_COMMIT && !(mapping.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
           mapping.RegionSize - (address - (uintptr_t)mapping.BaseAddress) >= length;
}

static bool is_entry_point(uintptr_t address, const Entry *entry)
{
    enum { PUSH_IMM32 = 0x68 };
    size_t length = entry->prologueLength + 1 + sizeof(uint32_t);
    if (!is_readable(address, length))
        return false;
    const uint8_t *code = (const uint8_t *)address;
    if (memcmp(code, entry->prologue, entry->prologueLength) != 0 || code[entry->prologueLength] != PUSH_IMM32)
        return false;

    uint32_t traceString;
    memcpy(&traceString, code + entry->prologueLength + 1, sizeof(traceString));
    char expected[32];
    int expectedLength = snprintf(expected, sizeof(expected), "enter hasp_%s\n", entry->name);
    return is_readable(traceString, (size_t)expectedLength + 1) &&
           memcmp((const void *)(uintptr_t)traceString, expected, (size_t)expectedLength + 1) == 0;
}

static const char *insert_error(Es1HaspInsertResult result)
{
    switch (result)
    {
    case ES1_HASP_INSERT_BAD_DEFINITION:
        return "the key definition is invalid";
    case ES1_HASP_INSERT_BAD_SERIAL:
        return "the serial is not 12 digits";
    case ES1_HASP_INSERT_STORAGE_SIZE:
        return "the stored key has the wrong size; delete the file to start from a new key";
    case ES1_HASP_INSERT_STORAGE_IO:
        return "the stored key cannot be read or written";
    default:
        return "unknown error";
    }
}

bool es1_hasp_attach(const Es1HaspSetup *setup)
{
    const Es1HaspDongle *dongle = setup->dongle;
    for (size_t index = 0; index < ENTRY_COUNT; ++index)
    {
        uintptr_t address = entry_address(setup->api, &entries[index]);
        if (!is_entry_point(address, &entries[index]))
        {
            log_error(plfBoot, "HASP (%s): %#x is not hasp_%s in this executable; no key attached",
                      dongle->name, (unsigned)address, entries[index].name);
            return false;
        }
    }

    Es1HaspInsertResult inserted = es1_hasp_dongle_insert(dongle, setup->serial, setup->storagePath);
    if (inserted != ES1_HASP_INSERTED)
    {
        log_error(plfBoot, "HASP (%s): %s%s%s", dongle->name, insert_error(inserted),
                  setup->storagePath ? ": " : "", setup->storagePath ? setup->storagePath : "");
        return false;
    }

    for (size_t index = 0; index < ENTRY_COUNT; ++index)
    {
        void *target = (void *)entry_address(setup->api, &entries[index]);
        MH_STATUS status = MH_CreateHook(target, entries[index].replacement, NULL);
        if (status != MH_OK)
        {
            log_error(plfBoot, "HASP (%s): cannot hook hasp_%s (%s)", dongle->name, entries[index].name,
                      MH_StatusToString(status));
            while (index > 0)
                MH_RemoveHook((void *)entry_address(setup->api, &entries[--index]));
            es1_hasp_dongle_remove();
            return false;
        }
    }

    log_info(plfBoot, "HASP (%s): feature %#x, serial %.6s-%.6s, %s%s", dongle->name, (unsigned)dongle->feature,
             setup->serial, setup->serial + 6, setup->storagePath ? "stored in " : "not stored",
             setup->storagePath ? setup->storagePath : "");
    return true;
}
