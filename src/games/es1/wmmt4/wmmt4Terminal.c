#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "hooks/network.h"
#include "log/log.h"
#include "wmmt4Config.h"
#include "wmmt4Terminal.h"

/* The cabinets of one shop find each other with UDP heartbeats to a multicast group on port 50765.
 * Here the heartbeats stay on this PC. A drive sends them to the terminal emulator beside it, which
 * listens on port 50766. The game run as a terminal sends them to port 50765 on the loopback, its
 * own port, and so hears itself. */
enum {
    CABINET_PORT = 50765,
    TERMINAL_EMULATOR_PORT = 50766,
    MULTICAST_ADDRESS = 0xe1000001,
};

typedef struct {
    SOCKET cabinetSocket;
    bool terminal;     /* This game runs as the terminal. */
    uint16_t peerPort; /* Host byte order. */
    bool heartbeatReported;
} TerminalLink;

static SRWLOCK terminalLock = SRWLOCK_INIT;
static TerminalLink terminalLink = {.cabinetSocket = INVALID_SOCKET};
static uint32_t terminalLoopback = INADDR_LOOPBACK;

static struct sockaddr_in loopback_endpoint(uint16_t port)
{
    return (struct sockaddr_in){
        .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(terminalLoopback),
    };
}

static bool is_endpoint(const struct sockaddr *address, int length, uint32_t ip, uint16_t port)
{
    const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)address;
    return address && length >= (int)sizeof(*ipv4) && ipv4->sin_family == AF_INET &&
           ipv4->sin_addr.s_addr == htonl(ip) && ipv4->sin_port == htons(port);
}

/* Debug log of the game's own binds and connects, with the Winsock error of a failed one. */
static int report_socket_call(const char *call, const struct sockaddr *address, int length, int result)
{
    int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (address && length >= (int)sizeof(struct sockaddr_in) && address->sa_family == AF_INET) {
        const struct sockaddr_in *endpoint = (const struct sockaddr_in *)address;
        uint32_t ip = ntohl(endpoint->sin_addr.s_addr);
        log_debug(plfNetwork, "WMMT4: %s %u.%u.%u.%u:%u -> %d (Winsock error %d)", call, ip >> 24, (ip >> 16) & 255,
                  (ip >> 8) & 255, ip & 255, ntohs(endpoint->sin_port), result, error);
    } else {
        log_debug(plfNetwork, "WMMT4: %s (not IPv4) -> %d (Winsock error %d)", call, result, error);
    }
    WSASetLastError(error);
    return result;
}

static int bind_cabinet(SOCKET s, const struct sockaddr *address, int length)
{
    if (!is_endpoint(address, length, INADDR_ANY, CABINET_PORT))
        return report_socket_call("bind", address, length, bind(s, address, length));

    int type, typeSize = sizeof(type);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&type, &typeSize) == SOCKET_ERROR || type != SOCK_DGRAM)
        return bind(s, address, length);

    bool terminal = wmmt4_is_terminal();
    struct sockaddr_in localCabinet = loopback_endpoint(CABINET_PORT);
    int result = !terminal && terminalLoopback != INADDR_LOOPBACK
        ? bind(s, (const struct sockaddr *)&localCabinet, sizeof(localCabinet))
        : bind(s, address, length);
    if (result == SOCKET_ERROR)
        return result;
    TerminalLink next = {
        .cabinetSocket = s,
        .terminal = terminal,
        .peerPort = terminal ? CABINET_PORT : TERMINAL_EMULATOR_PORT,
    };

    AcquireSRWLockExclusive(&terminalLock);
    terminalLink = next;
    ReleaseSRWLockExclusive(&terminalLock);
    return result;
}

/* The drive sends its RPCs and resources over TLS to the terminal it heard
 * (https://<terminal>:50765, WMN4r 0x80a5616). The heartbeat says the terminal
 * is 192.168.92.10; the terminal emulator itself listens on the loopback. */
static int connect_cabinet(SOCKET s, const struct sockaddr *address, int length)
{
    if (wmmt4_is_terminal() ||
        !is_endpoint(address, length, WMMT4_TERMINAL_IPV4, CABINET_PORT))
        return report_socket_call("connect", address, length, connect(s, address, length));

    static LONG reported;
    if (InterlockedExchange(&reported, 1) == 0)
        log_info(plfNetwork, "WMMT4: the drive's requests to the terminal go to the terminal emulator on the loopback");
    struct sockaddr_in emulator = loopback_endpoint(CABINET_PORT);
    return connect(s, (const struct sockaddr *)&emulator, sizeof(emulator));
}

static int send_cabinet(SOCKET s, const char *bytes, int size, int flags,
                        const struct sockaddr *address, int length)
{
    if (!is_endpoint(address, length, MULTICAST_ADDRESS, CABINET_PORT))
        return sendto(s, bytes, size, flags, address, length);

    AcquireSRWLockExclusive(&terminalLock);
    if (s != terminalLink.cabinetSocket) {
        ReleaseSRWLockExclusive(&terminalLock);
        return sendto(s, bytes, size, flags, address, length);
    }

    /* Keep cabinet discovery inside this machine. */
    struct sockaddr_in peer = loopback_endpoint(terminalLink.peerPort);
    int sent = sendto(s, bytes, size, flags, (const struct sockaddr *)&peer, sizeof(peer));
    int error = sent == SOCKET_ERROR ? WSAGetLastError() : 0;
    ReleaseSRWLockExclusive(&terminalLock);
    if (sent == SOCKET_ERROR) {
        WSASetLastError(error);
        return SOCKET_ERROR;
    }
    return size;
}

static int receive_cabinet(SOCKET s, char *bytes, int size, int flags, struct sockaddr *address, int *length)
{
    int received = recvfrom(s, bytes, size, flags, address, length);
    if (received < 8 || !address || !length)
        return received;

    AcquireSRWLockExclusive(&terminalLock);
    if (s == terminalLink.cabinetSocket && is_endpoint(address, *length, terminalLoopback, terminalLink.peerPort)) {
        struct sockaddr_in *source = (struct sockaddr_in *)address;
        uint32_t ip = terminalLink.terminal ? WMMT4_DRIVE_IPV4 : WMMT4_TERMINAL_IPV4;
        source->sin_addr.s_addr = htonl(ip);
        source->sin_port = htons(CABINET_PORT);
        if (!terminalLink.heartbeatReported) {
            terminalLink.heartbeatReported = true;
            log_info(plfNetwork, "WMMT4: %s heartbeat received",
                     terminalLink.terminal ? "local terminal" : "terminal");
        }
    }
    ReleaseSRWLockExclusive(&terminalLock);
    return received;
}

/* The game joins the cabinet group without naming an interface. Windows would then pick the
 * interface with the lowest metric, connected or not; the heartbeats travel on the loopback. */
static int set_cabinet_option(SOCKET s, int level, int name, const char *value, int length)
{
    struct ip_mreq request;
    bool membership = level == IPPROTO_IP && (name == IP_ADD_MEMBERSHIP || name == IP_DROP_MEMBERSHIP) &&
                      value && length >= (int)sizeof(request);
    if (membership)
        memcpy(&request, value, sizeof(request));
    if (!membership || request.imr_multiaddr.s_addr != htonl(MULTICAST_ADDRESS) ||
        request.imr_interface.s_addr != htonl(INADDR_ANY))
        return setsockopt(s, level, name, value, length);

    request.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    int result = setsockopt(s, level, name, (const char *)&request, sizeof(request));
    int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    log_debug(plfNetwork, "WMMT4: cabinet group %s on the loopback interface -> %d (Winsock error %d)",
              name == IP_ADD_MEMBERSHIP ? "joined" : "left", result, error);
    WSASetLastError(error);
    return result;
}

void wmmt4_terminal_install(uint32_t loopback)
{
    terminalLoopback = loopback;
    netFunc bridge = {
        .connect = connect_cabinet,
        .bind = bind_cabinet,
        .recvfrom = receive_cabinet,
        .sendto = send_cabinet,
        .setsockopt = set_cabinet_option,
    };
    InitNetworkBridge(&bridge);
}
