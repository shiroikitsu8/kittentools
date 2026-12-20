#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "es1HaspDongle.h"

enum
{
    /* Unconfirmed: the session limit of a real key. */
    MAX_SESSIONS = 32,
    FEATURE_TYPE_MASK = 0xffff0000,
    PROGRAM_NUMBER_FEATURE = 0xffff0000,
    /* The library rejects larger offsets and lengths before asking the key. */
    MAX_TRANSFER = 0xffff,
    MIN_CRYPT_LENGTH = 16,
};

static SRWLOCK lock = SRWLOCK_INIT;
static const Es1HaspDongle *inserted;
static uint8_t *memory;
static uint32_t openSessions;
static char storage[MAX_PATH];
static char storageTemporary[MAX_PATH];

static uint32_t session_bit(uint32_t handle)
{
    return handle > 0 && handle <= MAX_SESSIONS ? UINT32_C(1) << (handle - 1) : 0;
}

static bool is_open(uint32_t handle)
{
    return inserted && (openSessions & session_bit(handle)) != 0;
}

static void write_system_block(const char serial[ES1_HASP_SERIAL_DIGITS])
{
    uint8_t *block = memory + ES1_HASP_SYSTEM_OFFSET;
    memcpy(block, serial, ES1_HASP_SERIAL_DIGITS);
    uint8_t sum = 0;
    for (size_t index = 0; index < ES1_HASP_SYSTEM_SIZE - 2; ++index)
        sum += block[index];
    block[ES1_HASP_SYSTEM_SIZE - 2] = sum;
    block[ES1_HASP_SYSTEM_SIZE - 1] = sum ^ UINT8_MAX;
}

static bool save(void)
{
    FILE *file = fopen(storageTemporary, "wb");
    if (!file)
        return false;
    bool written = fwrite(memory, 1, inserted->mainSize, file) == inserted->mainSize;
    written = fclose(file) == 0 && written;
    if (written && MoveFileExA(storageTemporary, storage, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return true;
    DeleteFileA(storageTemporary);
    return false;
}

typedef enum
{
    STORED_ABSENT,
    STORED_LOADED,
    STORED_WRONG_SIZE,
    STORED_UNREADABLE,
} StoredImage;

static StoredImage load(uint32_t size)
{
    FILE *file = fopen(storage, "rb");
    if (!file)
        return GetFileAttributesA(storage) == INVALID_FILE_ATTRIBUTES ? STORED_ABSENT : STORED_UNREADABLE;
    size_t count = fread(memory, 1, size, file);
    bool more = count == size && fgetc(file) != EOF;
    bool failed = ferror(file) != 0;
    fclose(file);
    if (failed)
        return STORED_UNREADABLE;
    return count == size && !more ? STORED_LOADED : STORED_WRONG_SIZE;
}

static void discard(void)
{
    free(memory);
    memory = NULL;
    inserted = NULL;
    openSessions = 0;
    storage[0] = '\0';
}

static Es1HaspInsertResult insert(const Es1HaspDongle *dongle, const char serial[ES1_HASP_SERIAL_DIGITS],
                                  const char *storagePath)
{
    if (!dongle || (dongle->feature & FEATURE_TYPE_MASK) != PROGRAM_NUMBER_FEATURE ||
        dongle->mainSize < ES1_HASP_SYSTEM_OFFSET + ES1_HASP_SYSTEM_SIZE || dongle->mainSize > MAX_TRANSFER ||
        (storagePath && strlen(storagePath) + sizeof(".tmp") > sizeof(storage)))
        return ES1_HASP_INSERT_BAD_DEFINITION;
    for (size_t index = 0; index < ES1_HASP_SERIAL_DIGITS; ++index)
        if (!serial || serial[index] < '0' || serial[index] > '9')
            return ES1_HASP_INSERT_BAD_SERIAL;

    discard();
    memory = calloc(dongle->mainSize, 1);
    if (!memory)
        return ES1_HASP_INSERT_STORAGE_IO;
    inserted = dongle;

    StoredImage stored = STORED_ABSENT;
    if (storagePath)
    {
        snprintf(storage, sizeof(storage), "%s", storagePath);
        snprintf(storageTemporary, sizeof(storageTemporary), "%s.tmp", storagePath);
        stored = load(dongle->mainSize);
    }
    if (stored == STORED_WRONG_SIZE || stored == STORED_UNREADABLE)
    {
        discard();
        return stored == STORED_WRONG_SIZE ? ES1_HASP_INSERT_STORAGE_SIZE : ES1_HASP_INSERT_STORAGE_IO;
    }

    uint8_t before[ES1_HASP_SYSTEM_SIZE];
    memcpy(before, memory + ES1_HASP_SYSTEM_OFFSET, sizeof(before));
    if (stored == STORED_ABSENT && dongle->format)
        dongle->format(memory, dongle->mainSize);
    write_system_block(serial);

    bool changed = stored == STORED_ABSENT ||
                   memcmp(before, memory + ES1_HASP_SYSTEM_OFFSET, sizeof(before)) != 0;
    if (storagePath && changed && !save())
    {
        discard();
        return ES1_HASP_INSERT_STORAGE_IO;
    }
    return ES1_HASP_INSERTED;
}

Es1HaspInsertResult es1_hasp_dongle_insert(const Es1HaspDongle *dongle, const char serial[ES1_HASP_SERIAL_DIGITS],
                                           const char *storagePath)
{
    AcquireSRWLockExclusive(&lock);
    Es1HaspInsertResult result = insert(dongle, serial, storagePath);
    ReleaseSRWLockExclusive(&lock);
    return result;
}

void es1_hasp_dongle_remove(void)
{
    AcquireSRWLockExclusive(&lock);
    discard();
    ReleaseSRWLockExclusive(&lock);
}

int es1_hasp_dongle_login(uint32_t feature, const void *vendorCode, uint32_t *handle)
{
    (void)vendorCode;
    /* Unconfirmed: the library's answer to a NULL handle pointer. */
    if (!handle)
        return ES1_HASP_INV_PARAMETER;
    *handle = 0;
    if ((feature & FEATURE_TYPE_MASK) != PROGRAM_NUMBER_FEATURE)
        return ES1_HASP_FEATURE_TYPE_NOT_IMPL;

    AcquireSRWLockExclusive(&lock);
    int status = ES1_HASP_OK;
    /* Unconfirmed: the status for a key with another program number, or for no key. */
    if (!inserted || feature != inserted->feature)
        status = ES1_HASP_FEATURE_NOT_FOUND;
    else
    {
        uint32_t slot = 1;
        while (slot <= MAX_SESSIONS && (openSessions & session_bit(slot)))
            ++slot;
        if (slot > MAX_SESSIONS)
            status = ES1_HASP_TOO_MANY_SESSIONS;
        else
        {
            openSessions |= session_bit(slot);
            /* The layout of a real handle's lower half is not known. */
            *handle = slot;
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return status;
}

int es1_hasp_dongle_logout(uint32_t handle)
{
    AcquireSRWLockExclusive(&lock);
    bool open = is_open(handle);
    if (open)
        openSessions &= ~session_bit(handle);
    ReleaseSRWLockExclusive(&lock);
    return open ? ES1_HASP_OK : ES1_HASP_INV_HND;
}

static int crypt_status(uint32_t handle, const void *data, uint32_t length)
{
    /* The library tests the length against 8 before the handle and against 16 after it. */
    if (length < MIN_CRYPT_LENGTH / 2)
        return ES1_HASP_TOO_SHORT;
    AcquireSRWLockShared(&lock);
    bool open = is_open(handle);
    ReleaseSRWLockShared(&lock);
    if (!open)
        return ES1_HASP_INV_HND;
    if (length < MIN_CRYPT_LENGTH)
        return ES1_HASP_TOO_SHORT;
    /* Unconfirmed: the library's answer to a NULL buffer. */
    return data ? ES1_HASP_OK : ES1_HASP_INV_PARAMETER;
}

int es1_hasp_dongle_encrypt(uint32_t handle, void *data, uint32_t length)
{
    return crypt_status(handle, data, length);
}

int es1_hasp_dongle_decrypt(uint32_t handle, void *data, uint32_t length)
{
    return crypt_status(handle, data, length);
}

/* The order of the tests is the library's. */
static int transfer_status(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, const void *data)
{
    if (!is_open(handle))
        return ES1_HASP_INV_HND;
    if (file != ES1_HASP_MAIN_FILE && file != ES1_HASP_LICENCE_FILE)
        return ES1_HASP_INV_FILEID;
    if (offset > MAX_TRANSFER || length > MAX_TRANSFER)
        return ES1_HASP_MEM_RANGE;
    if (!length)
        return ES1_HASP_OK;
    /* The licence file is not modelled; it is presented as empty. */
    uint32_t size = file == ES1_HASP_MAIN_FILE ? inserted->mainSize : 0;
    if (offset + length > size)
        return ES1_HASP_MEM_RANGE;
    /* Unconfirmed: the library's answer to a NULL buffer. */
    return data ? ES1_HASP_OK : ES1_HASP_INV_PARAMETER;
}

int es1_hasp_dongle_read(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, void *data)
{
    AcquireSRWLockShared(&lock);
    int status = transfer_status(handle, file, offset, length, data);
    if (status == ES1_HASP_OK && length)
        memcpy(data, memory + offset, length);
    ReleaseSRWLockShared(&lock);
    return status;
}

int es1_hasp_dongle_write(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, const void *data)
{
    AcquireSRWLockExclusive(&lock);
    int status = transfer_status(handle, file, offset, length, data);
    if (status == ES1_HASP_OK && length)
    {
        uint8_t *previous = NULL;
        if (storage[0])
        {
            previous = malloc(length);
            if (previous)
                memcpy(previous, memory + offset, length);
            else
                status = ES1_HASP_SYS_ERR;
        }
        if (status == ES1_HASP_OK)
        {
            memcpy(memory + offset, data, length);
            if (storage[0] && !save())
            {
                memcpy(memory + offset, previous, length);
                status = ES1_HASP_SYS_ERR;
            }
        }
        free(previous);
    }
    ReleaseSRWLockExclusive(&lock);
    return status;
}

int es1_hasp_dongle_get_size(uint32_t handle, uint32_t file, uint32_t *size)
{
    AcquireSRWLockShared(&lock);
    int status = ES1_HASP_OK;
    if (!is_open(handle))
        status = ES1_HASP_INV_HND;
    else if (file != ES1_HASP_MAIN_FILE && file != ES1_HASP_LICENCE_FILE)
        status = ES1_HASP_INV_FILEID;
    /* Unconfirmed: the library's answer to a NULL size pointer. */
    else if (!size)
        status = ES1_HASP_INV_PARAMETER;
    else
        *size = file == ES1_HASP_MAIN_FILE ? inserted->mainSize : 0;
    ReleaseSRWLockShared(&lock);
    return status;
}
