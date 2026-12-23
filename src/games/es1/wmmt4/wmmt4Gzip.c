/*
Source: https://github.com/axylol/line-mt4/blob/main/compress.cpp
*/

#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <MinHook.h>
#include <zlib.h>
#include "log/log.h"
#include "wmmt4Gzip.h"

/* Sys_LoadRequest fields used by the asynchronous asset loader. */
typedef struct
{
    unsigned char reserved[276];
    void *user;
    void *heap;
    int alignment;
} LoadRequest;

_Static_assert(offsetof(LoadRequest, alignment) == 284, "WMMT4 load request layout");

typedef struct PendingLoad
{
    void *user;
    void *heap;
    int alignment;
    struct PendingLoad *next;
} PendingLoad;

static PendingLoad *pending;
static SRWLOCK pendingLock = SRWLOCK_INIT;
static int (*original_load)(LoadRequest *);
static void (*original_callback)(int, void *, int, void *);
static void *(*nu_alloc)(int, size_t, size_t);
static void (*nu_free)(void *);
static void *(*heap_alloc)(size_t, size_t, void *) = (void *)0x0805e4f0;
static void (*heap_free)(void *, void *) = (void *)0x0805e710;

/* Keep the original user pointer and allocation policy until completion.
 * The callback may run on another thread or receive an unrelated request. */
static int load_asset(LoadRequest *request)
{
    PendingLoad *load = malloc(sizeof(*load));
    if (!load)
        return original_load(request);
    load->user = request->user;
    load->heap = request->heap;
    load->alignment = request->alignment;
    AcquireSRWLockExclusive(&pendingLock);
    load->next = pending;
    pending = load;
    ReleaseSRWLockExclusive(&pendingLock);
    request->user = load;
    return original_load(request);
}

static PendingLoad *take_load(void *user)
{
    AcquireSRWLockExclusive(&pendingLock);
    PendingLoad **link = &pending;
    while (*link && *link != user)
        link = &(*link)->next;
    PendingLoad *load = *link;
    if (load)
        *link = load->next;
    ReleaseSRWLockExclusive(&pendingLock);
    return load;
}

/* The packer emits a single gzip member. Validate its CRC and little-endian
 * ISIZE before releasing the game's compressed buffer. */
static void *unpack(const unsigned char *data, int size, uint32_t *length)
{
    if (size < 18)
        return NULL;
    memcpy(length, data + size - 4, sizeof(*length));
    if (*length > INT_MAX)
        return NULL;
    unsigned char *output = malloc(*length + 1);
    if (!output)
        return NULL;
    z_stream stream = {0};
    stream.next_in = (Bytef *)data;
    stream.avail_in = size;
    stream.next_out = output;
    stream.avail_out = *length + 1;
    if (inflateInit2(&stream, MAX_WBITS + 16) == Z_OK)
    {
        int status = inflate(&stream, Z_FINISH);
        inflateEnd(&stream);
        if (status == Z_STREAM_END && stream.total_out == *length && !stream.avail_in)
            return output;
    }
    free(output);
    return NULL;
}

static void asset_loaded(int result, void *buffer, int size, void *user)
{
    PendingLoad *load = take_load(user);
    if (!load)
    {
        original_callback(result, buffer, size, user);
        return;
    }
    user = load->user;
    void *heap = load->heap;
    int alignment = load->alignment;
    free(load);
    if (result || !buffer || size < 2 || memcmp(buffer, "\x1f\x8b", 2))
    {
        original_callback(result, buffer, size, user);
        return;
    }

    uint32_t length;
    void *plain = unpack(buffer, size, &length);
    /* The game heap can be too small to hold both versions at once. */
    if (heap)
        heap_free(buffer, heap);
    else
        nu_free(buffer);

    void *asset = NULL;
    if (plain && length && alignment > 0)
    {
        size_t padded = (length + alignment - 1) / alignment * alignment;
        if (padded <= INT_MAX)
            asset = heap ? heap_alloc(padded, alignment, heap) : nu_alloc(0, alignment, padded);
        if (asset)
            memcpy(asset, plain, length);
    }
    if (!plain || (length && !asset))
    {
        log_error(plfHooks, "WMMT4: GZIP %s failed (%d bytes, alignment %d)",
                  plain ? "allocation" : "decompression", size, alignment);
        result = -1;
        length = 0;
    }
    else
        log_debug(plfHooks, "WMMT4: GZIP %d -> %u bytes", size, (unsigned)length);
    free(plain);
    original_callback(result, asset, (int)length, user);
}

void wmmt4_gzip_install(const wmmt4Version *version)
{
    if (version->client != WMMT4_JPN && version->client != WMMT4_CHN)
        return;
    bool isJP = version->client == WMMT4_JPN;

    nu_alloc = isJP ? (void *)0x089955c0 : (void *)0x08995650;
    nu_free = isJP ? (void *)0x08995620 : (void *)0x089956b0;
    void *load = (void *)0x0809bc40;
    void *callback = (void *)0x0809b480;
    MH_STATUS status = MH_CreateHook(load, load_asset, (void **)&original_load);
    if (status == MH_OK)
    {
        status = MH_CreateHook(callback, asset_loaded, (void **)&original_callback);
        if (status != MH_OK)
            MH_RemoveHook(load);
    }
    if (status != MH_OK)
        log_error(plfBoot, "WMMT4: cannot install GZIP support (%s)", MH_StatusToString(status));
}
