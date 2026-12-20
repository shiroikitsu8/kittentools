#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "es1HaspDongle.h"

typedef struct
{
    uintptr_t login, logout, encrypt, decrypt, read, write, getSize;
} Es1HaspApi;

typedef struct
{
    const Es1HaspDongle *dongle;
    const Es1HaspApi *api;
    const char *serial;
    const char *storagePath;
} Es1HaspSetup;

bool es1_hasp_attach(const Es1HaspSetup *setup);
