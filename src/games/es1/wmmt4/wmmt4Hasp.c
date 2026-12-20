#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "wmmt4Hasp.h"
#include "wmmt4Config.h"
#include "../es1Hasp.h"
#include "wmmt4Version.h"
#include "log/log.h"

enum
{
    /* Unconfirmed: the size of a real key's file 0xfff0. The game reads up to here. */
    WMMT4_HASP_MAIN_SIZE = 0xd40,
};

static void read_serial(const char *text, const char *fallback, const char *key,
                        char serial[ES1_HASP_SERIAL_DIGITS])
{
    static const char digits[] = "0123456789";
    size_t first = strspn(text, digits);
    if (first == ES1_HASP_SERIAL_DIGITS && text[first] == '\0' && text[5] == fallback[5]) {
        memcpy(serial, text, ES1_HASP_SERIAL_DIGITS);
        return;
    }

    if (first != 6 || text[5] != fallback[5] || text[6] != '-' ||
        strlen(text + 7) != 6 || strspn(text + 7, digits) != 6) {
        log_warn(plfBoot, "WMMT4: invalid [wmmt4] %s for this cabinet role; using %s", key, fallback);
        text = fallback;
    }
    memcpy(serial, text, 6);
    memcpy(serial + 6, text + 7, 6);
}

static void write_be32(uint8_t *destination, uint32_t number)
{
    uint32_t bigEndian = htonl(number);
    memcpy(destination, &bigEndian, sizeof(bigEndian));
}

static void checksum_record(uint8_t *record)
{
    uint32_t crc = UINT32_MAX;
    for (size_t index = 0; index < 12; ++index)
    {
        crc ^= (uint32_t)record[index] << 24;
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc << 1) ^ ((crc >> 31) * UINT32_C(0x04c11db7));
    }
    write_be32(record + 12, crc);
}

/* The game checks byte 0 and takes the valid one of the two point records at
 * 0x10 and 0x20: cost, limit and used points, then CRC-32/MPEG-2, big-endian.
 * Unconfirmed: the values a factory key holds, and the record at 0x00 beyond
 * byte 0, which follows PacLoader's ES1 WMMT4 module at revision 33537410. */
static void format_key(uint8_t *memory, uint32_t size)
{
    (void)size;
    memory[0] = 1;
    write_be32(memory + 4, 5);
    checksum_record(memory);

    uint8_t *points = memory + 16;
    write_be32(points, 1);
    write_be32(points + 4, 9999);
    write_be32(points + 8, 1);
    checksum_record(points);
    memcpy(points + 16, points, 16);
}

static const Es1HaspDongle wmmt4Key = {
    .name = "WMMT4",
    .feature = UINT32_C(0xffff4800),
    .mainSize = WMMT4_HASP_MAIN_SIZE,
    .format = format_key,
};

void wmmt4_hasp_install(const wmmt4Version *version)
{
    if (version->client != WMMT4_JPN && version->client != WMMT4_CHN)
        return;
    
    // Left is JP, right is CN
    const bool isJP = version->client == WMMT4_JPN;
    const uintptr_t HASP_LOGIN_ADDRESS = isJP ? 0x08921fd0 : 0x08922060;
    const uintptr_t HASP_LOGOUT_ADDRESS = isJP ? 0x08922070 : 0x08922100;
    const uintptr_t HASP_ENCRYPT_ADDRESS = isJP ? 0x0892215c : 0x089221EC;
    const uintptr_t HASP_DECRYPT_ADDRESS = isJP ? 0x08922248 : 0x089222D8;
    const uintptr_t HASP_GETSIZE_ADDRESS = isJP ? 0x08922f60 : 0x08922FF0;
    const uintptr_t HASP_READ_ADDRESS = isJP ? 0x08922dc8 : 0x08922E58;
    const uintptr_t HASP_WRITE_ADDRESS = isJP ? 0x08922e94 : 0x08922F24;

    bool terminal = wmmt4_is_terminal();
    char serial[ES1_HASP_SERIAL_DIGITS];
    if (terminal)
        read_serial(Wmmt4Config.hasp_terminal_serial, WMMT4_DEFAULT_TERMINAL_SERIAL, "hasp_terminal_serial", serial);
    else
        read_serial(Wmmt4Config.hasp_drive_serial, WMMT4_DEFAULT_DRIVE_SERIAL, "hasp_drive_serial", serial);

    const Es1HaspApi api = {
        .login = HASP_LOGIN_ADDRESS,
        .logout = HASP_LOGOUT_ADDRESS,
        .encrypt = HASP_ENCRYPT_ADDRESS,
        .decrypt = HASP_DECRYPT_ADDRESS,
        .read = HASP_READ_ADDRESS,
        .write = HASP_WRITE_ADDRESS,
        .getSize = HASP_GETSIZE_ADDRESS,
    };

    CreateDirectoryA("kitten", NULL);
    const Es1HaspSetup setup = {
        .dongle = &wmmt4Key,
        .api = &api,
        .serial = serial,
        .storagePath = terminal ? "kitten/wmmt4_hasp_terminal.bin" : "kitten/wmmt4_hasp_drive.bin",
    };
    es1_hasp_attach(&setup);
}
