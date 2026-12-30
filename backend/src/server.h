#ifndef CHRONOS_SERVER_H
#define CHRONOS_SERVER_H

#include "siem_engine.h"

typedef struct {
    SiemEngine *engine;
    int port;
    volatile bool running;
} ChronosServer;

bool server_start(ChronosServer *srv, SiemEngine *engine, int port);

#endif /* CHRONOS_SERVER_H */
