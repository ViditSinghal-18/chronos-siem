#ifndef CHRONOS_COMMON_H
#define CHRONOS_COMMON_H

#ifdef __MINGW32__
  #ifndef __USE_MINGW_ANSI_STDIO
    #define __USE_MINGW_ANSI_STDIO 1
  #endif
#endif

#ifndef _WIN32
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef _WIN32
  #ifndef _WIN32_WINNT
    #define _WIN32_WINNT 0x0600
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <process.h>
#else
  #include <pthread.h>
  #include <unistd.h>
  #include <time.h>
#endif

typedef struct {
#ifdef _WIN32
    CRITICAL_SECTION cs;
#else
    pthread_mutex_t mtx;
#endif
} ChronosMutex;

void chronos_mutex_init(ChronosMutex *m);
void chronos_mutex_destroy(ChronosMutex *m);
void chronos_mutex_lock(ChronosMutex *m);
void chronos_mutex_unlock(ChronosMutex *m);

/* High-resolution monotonic clock in microseconds and wall epoch in milliseconds */
double chronos_now_us(void);
uint64_t chronos_epoch_ms(void);
void chronos_sleep_ms(unsigned int ms);

/* Portable string helpers */
char *chronos_strdup(const char *s);
void chronos_strlcpy(char *dst, const char *src, size_t dst_size);
void chronos_json_escape(const char *src, char *dst, size_t dst_size);

/* Parse IPv4 string "a.b.c.d" to uint32_t for deterministic ordering; returns true on valid IPv4 */
bool chronos_parse_ipv4(const char *ip, uint32_t *out_val);

/* Thread helper */
typedef void (*ChronosThreadFn)(void *arg);
bool chronos_thread_spawn(ChronosThreadFn fn, void *arg);

/* Shared SIEM log event structure */
typedef enum {
    SEV_INFO = 0,
    SEV_WARN = 1,
    SEV_HIGH = 2,
    SEV_CRITICAL = 3
} SeverityLevel;

typedef struct {
    uint64_t id;
    uint64_t timestamp_ms;
    char src_ip[32];
    char dst_host[32];
    char username[32];
    char endpoint[64];
    char payload[64];
    char action[24];
    char sensor[24];
    char signature_hit[64];
    int severity;
    int risk_delta;
    bool is_anomaly;
} LogEvent;

#endif /* CHRONOS_COMMON_H */
