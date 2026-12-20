#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Not supported: the key's cipher (data stays as the game's plaintext), vendor
 * code validation, the licence file 0xfff2, the real-time clock, session
 * information and updates. */

enum
{
    ES1_HASP_SERIAL_DIGITS = 12,
    ES1_HASP_MAIN_FILE = 0xfff0,
    ES1_HASP_LICENCE_FILE = 0xfff2,
    /* Every ES1 title read so far takes its serial from these 64 bytes. */
    ES1_HASP_SYSTEM_OFFSET = 0xd00,
    ES1_HASP_SYSTEM_SIZE = 0x40,
};

enum
{
    ES1_HASP_OK = 0,
    ES1_HASP_MEM_RANGE = 1,
    ES1_HASP_TOO_MANY_SESSIONS = 4,
    ES1_HASP_TOO_SHORT = 8,
    ES1_HASP_INV_HND = 9,
    ES1_HASP_INV_FILEID = 10,
    ES1_HASP_SYS_ERR = 13,
    ES1_HASP_FEATURE_TYPE_NOT_IMPL = 28,
    ES1_HASP_FEATURE_NOT_FOUND = 31,
    ES1_HASP_INV_PARAMETER = 501,
};

typedef struct
{
    const char *name;
    /* 0xffff0000 | program number */
    uint32_t feature;
    /* Size of file 0xfff0. Unconfirmed: the value of a real key. */
    uint32_t mainSize;
    void (*format)(uint8_t *memory, uint32_t size);
} Es1HaspDongle;

typedef enum
{
    ES1_HASP_INSERTED,
    ES1_HASP_INSERT_BAD_DEFINITION,
    ES1_HASP_INSERT_BAD_SERIAL,
    ES1_HASP_INSERT_STORAGE_SIZE,
    ES1_HASP_INSERT_STORAGE_IO,
} Es1HaspInsertResult;

Es1HaspInsertResult es1_hasp_dongle_insert(const Es1HaspDongle *dongle,
                                           const char serial[ES1_HASP_SERIAL_DIGITS],
                                           const char *storagePath);
void es1_hasp_dongle_remove(void);

int es1_hasp_dongle_login(uint32_t feature, const void *vendorCode, uint32_t *handle);
int es1_hasp_dongle_logout(uint32_t handle);
int es1_hasp_dongle_encrypt(uint32_t handle, void *data, uint32_t length);
int es1_hasp_dongle_decrypt(uint32_t handle, void *data, uint32_t length);
int es1_hasp_dongle_read(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, void *data);
int es1_hasp_dongle_write(uint32_t handle, uint32_t file, uint32_t offset, uint32_t length, const void *data);
int es1_hasp_dongle_get_size(uint32_t handle, uint32_t file, uint32_t *size);
