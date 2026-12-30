#include "siem_engine.h"
#include "server.h"
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    SiemEngine *engine;
    volatile bool *running;
} BgCtx;

static void baseline_stream_thread(void *arg) {
    BgCtx *ctx = (BgCtx *)arg;
    while (*(ctx->running)) {
        chronos_sleep_ms(800);
        if (!*(ctx->running)) break;
        siem_tick_baseline(ctx->engine);
    }
}

int main(int argc, char **argv) {
    int port = 8080;
    if (argc > 1) {
        int p = atoi(argv[1]);
        if (p > 0 && p < 65536) port = p;
    } else {
        const char *env_p = getenv("PORT");
        if (env_p) {
            int p = atoi(env_p);
            if (p > 0 && p < 65536) port = p;
        }
    }

    SiemEngine engine;
    if (!siem_init(&engine)) {
        fprintf(stderr, "[CHRONOS] Failed to initialize SIEM engine\n");
        return 1;
    }

    volatile bool bg_running = true;
    BgCtx bg_ctx = { &engine, &bg_running };
    if (!chronos_thread_spawn(baseline_stream_thread, &bg_ctx)) {
        fprintf(stderr, "[CHRONOS] Warning: failed to start baseline stream thread\n");
    }

    ChronosServer srv;
    server_start(&srv, &engine, port);

    bg_running = false;
    siem_destroy(&engine);
    return 0;
}
