#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <MinHook.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "wmmt4Network.h"
#include "wmmt4Config.h"
#include "wmmt4Terminal.h"
#include "wmmt4Version.h"
#include "elfLoader/elfLoader.h"
#include "hooks/network.h"
#include "log/log.h"

/* Fields used by WMN4r 1.10.18. IPv4 values are stored in host byte order. */
typedef struct {
    uint32_t reserved[2];
    uint32_t name;
    uint32_t address, netmask, gateway;
    uint32_t dhcp[3];
    uint32_t mac;
} Wmmt4Interface;

/* Network fields read by WMN4r 1.10.18. */
typedef struct {
    uint8_t reserved0[0x228];
    uint32_t cable;
    uint32_t gateway;
    uint8_t reserved1[0x244 - 0x230];
    uint32_t wifi;
    uint8_t reserved2[0x250 - 0x248];
    uint32_t ntp;
    uint8_t reserved3[0x274 - 0x254];
    uint32_t activeCheck;
} Wmmt4NetworkState;

_Static_assert(offsetof(Wmmt4NetworkState, cable) == 0x228 &&
               offsetof(Wmmt4NetworkState, gateway) == 0x22c &&
               offsetof(Wmmt4NetworkState, wifi) == 0x244 &&
               offsetof(Wmmt4NetworkState, ntp) == 0x250 &&
               offsetof(Wmmt4NetworkState, activeCheck) == 0x274, "WMMT4 network state offsets");

enum {
    NETWORK_READY = 3,
    CHECK_CABLE = 2,
    CHECK_GATEWAY = 3,
    CHECK_WIFI = 11,
    CHECK_CABLE_ONLY = 14,
    CHECK_NTP = 15,
};

static Wmmt4NetworkState **(*const guest_network)(void) = (void *)0x080a5c60;
static void (*const guest_apply_state)(Wmmt4NetworkState *, void *) = (void *)0x080a9b70;
static void (*const guest_assign)(uint32_t *, const char *) = (void *)0x080579c8;
static const char authFallbackAddress[] = "192.0.2.1";

static bool update_interface(Wmmt4Interface *adapter)
{
    /* Standalone cabinets use the ES1 subnet expected by startup.
     * Windows retains ownership of host addressing and the actual sockets. */
    const bool terminal = wmmt4_is_terminal();
    adapter->address = WMMT4_DRIVE_IPV4;
    adapter->netmask = 0xffffff00;
    adapter->gateway = 0xc0a85cfe;
    guest_assign(&adapter->name, "eth0");
    guest_assign(&adapter->mac, terminal ? "020000000010" : "020000000011");
    return true;
}

static bool check_local_cable(const Wmmt4NetworkState *state)
{
    /* The standalone cabinet retains its local interface after boot. */
    return state->cable == NETWORK_READY;
}

static void update_checks(void *result)
{
    Wmmt4NetworkState **network = guest_network();
    if (!network || !*network)
        return;

    Wmmt4NetworkState *state = *network;
    switch (state->activeCheck) {
    case CHECK_CABLE:
    case CHECK_CABLE_ONLY:
        state->cable = NETWORK_READY;
        break;
    case CHECK_GATEWAY:
        state->gateway = NETWORK_READY;
        break;
    case CHECK_WIFI:
        /* Only the terminal checks its Wi-Fi router (192.168.92.253), with a ping through the monitor.
         * The router is treated as present, like the cable and the gateway. */
        state->wifi = NETWORK_READY;
        break;
    case CHECK_NTP:
        /* The terminal's heartbeat carries the clock. */
        state->ntp = NETWORK_READY;
        break;
    }
    guest_apply_state(state, result);
}

static bool valid_auth_address(struct in_addr address)
{
    uint32_t ip = ntohl(address.s_addr);
    /* The ALL.Net client rejects loopback even when the server is on this PC. */
    return ip >= 0x01000000 && (ip >> 24) != 127 && ip < 0xe0000000;
}

static bool local_auth_address(char server[INET_ADDRSTRLEN])
{
    /* Ask Windows which address its normal route would use, without sending traffic. */
    SOCKADDR_INET destination = {.Ipv4.sin_family = AF_INET};
    if (InetPtonA(AF_INET, authFallbackAddress, &destination.Ipv4.sin_addr) != 1)
        return false;
    MIB_IPFORWARD_ROW2 route;
    SOCKADDR_INET source;
    return GetBestRoute2(NULL, 0, NULL, &destination, 0, &route, &source) == NO_ERROR &&
           source.si_family == AF_INET && valid_auth_address(source.Ipv4.sin_addr) &&
           InetNtopA(AF_INET, &source.Ipv4.sin_addr, server, INET_ADDRSTRLEN) != NULL;
}

static void configure_auth_dns(void)
{
    static const char *const hosts[] = {
        "nbgi.loc", "tenporouter.loc", "bbrouter.loc", "mobirouter.loc",
        "naominet.jp", "v388-front.mucha-prd.nbgi-amnet.jp", "v388-front.mucha-prd.bandainamcogames.cn"
    };
    const char *server = Wmmt4Config.auth_server;
    struct in_addr address;
    char local[INET_ADDRSTRLEN];
    if (InetPtonA(AF_INET, server, &address) != 1 || !valid_auth_address(address)) {
        if (_stricmp(server, "auto") != 0)
            log_warn(plfNetwork, "WMMT4: auth_server '%s' must be a non-loopback IPv4 address; using auto", server);
        if (local_auth_address(local)) {
            server = local;
        } else {
            server = authFallbackAddress;
            log_warn(plfNetwork, "WMMT4: no local IPv4 route; set auth_server to use online authentication");
        }
    }
    for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i) {
        if (!dns_hook_add(hosts[i], server)) {
            log_error(plfNetwork, "WMMT4: cannot configure DNS for %s", hosts[i]);
            return;
        }
#ifndef KITTEN_EMBED_ES1_LIBS
        static const char muchaPrefix[] = "v388-front.mucha-prd.";
        if (strncmp(hosts[i], muchaPrefix, sizeof(muchaPrefix) - 1) == 0 &&
            !elf_host_curl_resolve(hosts[i], server)) {
            log_error(plfNetwork, "WMMT4: cannot configure host curl for %s", hosts[i]);
            return;
        }
#endif
    }
    log_info(plfNetwork, "WMMT4: authentication and router DNS target %s", server);
}

static bool install_network_hooks(const wmmt4Version *version)
{
    // Left is JP, right is CN
    const bool isJP = version->client == WMMT4_JPN;
    const uintptr_t UPDATE_INTERFACE_ADDRESS = isJP ? 0x0821d4f0 : 0x0821D4F0;
    const uintptr_t UPDATE_CHECKS_ADDRESS = isJP ? 0x080aa7d0 : 0x080AA7D0;
    const uintptr_t CHECK_LOCAL_CABLE_ADDRESS = isJP ? 0x080a7810 : 0x080a7810;

    static const struct {
        uintptr_t address;
        void *replacement;
        uint8_t signature[12];
    } hooks[] = {
        {UPDATE_INTERFACE_ADDRESS, update_interface, {0x55, 0x89, 0xe5, 0x57, 0x56, 0x53, 0x81, 0xec, 0x6c, 0x24, 0x00, 0x00}},
        {UPDATE_CHECKS_ADDRESS, update_checks, {0x55, 0x89, 0xe5, 0x83, 0xec, 0x18, 0xe8, 0x85, 0xb4, 0xff, 0xff, 0x8b}},
        {CHECK_LOCAL_CABLE_ADDRESS, check_local_cable, {0x55, 0x89, 0xe5, 0x57, 0x56, 0x53, 0x83, 0xec, 0x7c, 0x8b, 0x75, 0x08}},
    };
    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); ++i) {
        const void *entry = (const void *)hooks[i].address;
        if (memcmp(entry, hooks[i].signature, sizeof(hooks[i].signature)) != 0) {
            log_error(plfBoot, "WMMT4: unexpected network routine at %p", entry);
            return false;
        }
    }
    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); ++i) {
        void *entry = (void *)hooks[i].address;
        MH_STATUS status = MH_CreateHook(entry, hooks[i].replacement, NULL);
        if (status != MH_OK) {
            while (i > 0)
                MH_RemoveHook((void *)hooks[--i].address);
            log_error(plfBoot, "WMMT4: cannot install ES1 network compatibility (%s)", MH_StatusToString(status));
            return false;
        }
    }
    return true;
}

static uint32_t terminal_loopback(void)
{
    struct in_addr address;
    const char *configured = Wmmt4Config.terminal_loopback;
    if (InetPtonA(AF_INET, configured, &address) == 1 && (ntohl(address.s_addr) >> 24) == 127)
        return ntohl(address.s_addr);

    log_warn(plfNetwork, "WMMT4: invalid terminal loopback '%s'; using 127.0.0.1", configured);
    return INADDR_LOOPBACK;
}

void wmmt4_network_install(const wmmt4Version *version)
{
    if (version->client != WMMT4_JPN && version->client != WMMT4_CHN && version->client != WMMT4_EXP)
        return;

    if (!install_network_hooks(version))
        return;

    // Left is JP, right is CN
    const bool isJP = version->client == WMMT4_JPN;
    const uintptr_t SSL_ADDRESS = isJP ? 0x08ae1f20 : 0x08AE1FB0;

    // disable ssl verify
    static const uint8_t ssl_verify_patch[] = {0x90, 0x90, 0x90};
    memcpy((void *)SSL_ADDRESS, ssl_verify_patch, sizeof(ssl_verify_patch));

    /* Only a drive has a terminal emulator beside it. */
    uint32_t loopback = wmmt4_is_terminal() ? INADDR_LOOPBACK : terminal_loopback();
    configure_auth_dns();
    wmmt4_terminal_install(loopback);
    log_info(plfBoot, "WMMT4: standalone ES1 network interface configured");
}
