#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <MinHook.h>

#include "games/games.h"
#include "devices/device.h"
#include "devices/namcoCardReader.h"
#include "devices/serialLink.h"
#include "elfLoader/glHooks.h"
#include "elfLoader/guestProcess.h"
#include "graphics/fpsLimiter.h"
#include "graphics/frameStall.h"
#include "graphics/glTrace.h"
#include "graphics/gpuVendor.h"
#include "graphics/gui.h"
#include "hooks/glx.h"
#include "../es1Audio.h"
#include "../es1CaStore.h"
#include "../es1Publisher.h"
#include "../es1Runtime.h"
#include "../h055.h"
#include "../str3.h"
#include "wmmt4CardReader.h"
#include "wmmt4Gzip.h"
#include "wmmt4Hasp.h"
#include "wmmt4Config.h"
#include "wmmt4Input.h"
#include "wmmt4Network.h"
#include "wmmt4Touch.h"
#include "wmmt4Version.h"
#include "log/log.h"

// WMMT4 Version
static const wmmt4Version wmmt4_version[] = {
    { 0x5031E0DB, "Wangan Midnight Maximum Tune 4 (JPN) Rev. 1.10.18", WMMT4_JPN }, /* Maximum Tune 4 JP 1.10.18 */
    { 0x13BE9652, "Wangan Midnight Maximum Tune 4 (CHN) Rev. 1.03.22", WMMT4_CHN }  /* Maximum Tune 4 CN 1.03.22 */
};

// WMMT4 Get Version
const wmmt4Version *wmmt4_get_version(uint32_t crc)
{
    for (size_t i = 0; i < sizeof(wmmt4_version) / sizeof(wmmt4_version[0]); i++)
    {
        if (wmmt4_version[i].crc == crc)
            return &wmmt4_version[i];
    }

    return NULL;
}

static void trace_guest_startup(int type, const char *format, ...)
{
    if (!format || strstr(format, "Wait()") || strstr(format, "Already Unloaded"))
        return;
    if (!strstr(format, "StartUp") && !strstr(format, "Terminal") &&
        !strstr(format, "E%") && !strstr(format, "network") && !strstr(format, "%s:") &&
        !strstr(format, "[BNGRW]"))
        return;
    char message[512];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    log_debug(plfBoot, "WMMT4 guest %p (level %d): %s", __builtin_return_address(0), type, message);
}

static int wmmt4_system(const char *command)
{
    static const char registerPublisher[] =
        "LANG=C;/usr/bin/sudo /usr/sbin/arcadepkgkey /opt/arcade/exec/v388-arcade.gpg v388-publisher >/dev/null 2>&1";
    if (strcmp(command, registerPublisher) != 0)
        return -1;

    static const Es1PublisherKey publisher = {
        .keyringPath = "v388-arcade.gpg",
        .registeredPath = "kitten/wmmt4-publisher.gpg",
        .publicKeySize = 601,
        .sha256 = {
            0xb5, 0xa6, 0x57, 0xd0, 0xef, 0x21, 0xc6, 0xc8, 0xcd, 0x0c, 0x4f, 0x50, 0x1e, 0x98, 0xcd, 0x16,
            0x33, 0x63, 0x0b, 0xb7, 0xef, 0xad, 0xc6, 0xc9, 0xb2, 0xd3, 0x4a, 0x77, 0x84, 0x21, 0x92, 0x92,
        },
    };
    return es1_register_publisher_key(&publisher) ? 0 : 1 << 8;
}

static void wmmt4_prepatch(uint32_t crc)
{
    (void)crc;
    const wmmt4Version *version = wmmt4_get_version(crc);

    log_warn(plfMisc, "  KittenTools By Project Sasayaki");
    log_warn(plfMisc, "  GAME:             %s", version->name); // Print game name
    log_warn(plfMisc, "  GAME ID:          SBWJ");
    log_warn(plfMisc, "  GPU:              %s", getGPUVendorName());

    if (version->client == WMMT4_CHN) 
        log_warn(plfMisc, "  WMMT4 CHN Support By Shiroi Kitsu");

    wmmt4_log_cabinet_mode();
    bool terminal = wmmt4_is_terminal();

    /* The ES1 launch script mounts these directories before starting the game. */
    static const char *const storage[] = {
        "save", "save/billing00", "save/billing01", "save/bookkeep00", "save/bookkeep01",
        "save/errorlog00", "save/errorlog01", "save/setting00", "save/setting01",
        "save/database00", "save/database01", "save/contents",
    };
    es1_prepare_storage(storage, sizeof(storage) / sizeof(storage[0]));
    es1_prepare_runtime();
    wmmt4_gzip_install(version);
    es1_enable_monitor(wmmt4_system);
    es1_map_ca_store();
    initFpsLimiter(60, 1, false);
    frameStall_init(Wmmt4Config.slow_frame_ms > 0 ? (unsigned)Wmmt4Config.slow_frame_ms : 0);
    if (Wmmt4Config.gl_trace)
        glTrace_enable();
    glx_use_limiter_video_sync();
    GLHooks_UseLegacyClampToEdge();
    _putenv_s("__NU_ENABLE_LESSER_SPARSE_LOAD_MODEL", "1");
    es1_audio_install();
    if (!terminal)
        str3_attach();

    wmmt4_hasp_install(version);
    wmmt4_network_install(version);

    if (getenv("KITTEN_WMMT4_TRACE")) {
        MH_STATUS status = MH_CreateHook((void *)0x0809ddb0, trace_guest_startup, NULL);
        if (status != MH_OK)
            log_warn(plfBoot, "WMMT4: cannot enable guest startup tracing (%s)", MH_StatusToString(status));
    }
    if (terminal)
        wmmt4_touch_install();
}

static bool is_wmmt4(uint32_t crc)
{
    return wmmt4_get_version(crc) != NULL;
}

static void tuning_card_reader_settings(NamcoCardReaderSettings *settings)
{
    settings->cardDir = Wmmt4Config.tuning_card_dir;
    settings->cardFile = Wmmt4Config.tuning_card_file;
    settings->autoInsert = Wmmt4Config.tuning_card_auto_insert;
    settings->speedEmulation = Wmmt4Config.tuning_card_speed_emulation;
    settings->readWaitsForCard = true;
    settings->printFontFile = Wmmt4Config.tuning_card_print_font_file;
    settings->printFontName = Wmmt4Config.tuning_card_print_font_name;
    settings->printTemplate = Wmmt4Config.tuning_card_print_template;
}

/* The terminal's magnetic card reader, which takes a WMMT3DX+ tuning card over. The game's device
   settings (data/Device/DeviceSetting.lua, MGCARD) put it on /dev/ttyS1; a drive has its card
   dispenser's reader on that port instead (h055.c). The reader is the one WMMT3 has: the game talks
   to it through the same class (clCardPrinter) with the same commands. One thing differs: this
   game asks for the read before the card is inserted, and the read waits (readWaitsForCard). */
static void attach_tuning_card_reader(void)
{
    DeviceDescriptor reader = {
        .fd = -1,
        .emulate = 1,
        .mountPoint = "/dev/ttyS1",
        .redirectPoint = "NUL",
        .type = DEVICE_TYPE_SERIAL1,
        .name = "tuning card reader",
        .init = namcoCardReaderInit,
        .ioctl = namcoCardReaderIoctl,
        .read = namcoCardReaderRead,
        .write = namcoCardReaderWrite,
        .close = namcoCardReaderClose,
        .readReady = namcoCardReaderReadReady,
    };
    namcoCardReaderSetSettingsSource(tuning_card_reader_settings);
    if (attachDevice(&reader) != 0)
        log_error(plfJvs, "WMMT4: cannot attach the tuning card reader on %s", reader.mountPoint);
}

static void attach_main_reader_link(void)
{
    DeviceDescriptor link = {
        .fd = -1,
        .emulate = 1,
        .mountPoint = "/dev/ttyS3",
        .redirectPoint = "NUL",
        .type = DEVICE_TYPE_SERIAL3,
        .name = "card reader",
        .init = serialLinkInit,
        .ioctl = serialLinkIoctl,
        .read = serialLinkRead,
        .write = serialLinkWrite,
        .close = serialLinkClose,
        .setattr = serialLinkSetAttr,
        .readReady = serialLinkReadReady,
    };
    serialLinkConfigure(Wmmt4Config.card_reader_port, "Card reader");
    serialLinkKeepBytesUntilConnected();
    if (attachDevice(&link) != 0)
        log_error(plfJvs, "WMMT4: cannot attach the card reader on %s", link.mountPoint);
}

static void wmmt4_init(void)
{
    graphics_set_window_title("WANGAN MIDNIGHT MAXIMUM TUNE 4");
    wmmt4_configure_display();
    InitDevices();
    /* The replay child runs the monitor. The game process owns cabinet devices. */
    if (!guest_process_is_replay()) {
        wmmt4_card_reader_init();
        wmmt4_input_init();
        if (wmmt4_card_reader_external())
            attach_main_reader_link();
        h055_attach(!wmmt4_card_reader_external(), !wmmt4_is_terminal());
        if (wmmt4_is_terminal())
            attach_tuning_card_reader();
    }
}

static const GameModule WMMT4_Module = {
    .name = "WMMT4",
    .detect = is_wmmt4,
    .init = wmmt4_init,
    .prepatch = wmmt4_prepatch,
    .sharedConfig = CONFIG_GROUP_NETWORK,
    .config = &Wmmt4ConfigTable,
    .legacyConfigPath = "kitten/wmmt4.ini",
};

MODULE_REGISTER(WMMT4_Module);
