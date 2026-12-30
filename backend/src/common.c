#include "common.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

#ifdef _WIN32
static double g_qpc_freq_mhz = 0.0;
#endif

void chronos_mutex_init(ChronosMutex *m) {
#ifdef _WIN32
    InitializeCriticalSection(&m->cs);
#else
    pthread_mutex_init(&m->mtx, NULL);
#endif
}

void chronos_mutex_destroy(ChronosMutex *m) {
#ifdef _WIN32
    DeleteCriticalSection(&m->cs);
#else
    pthread_mutex_destroy(&m->mtx);
#endif
}

void chronos_mutex_lock(ChronosMutex *m) {
#ifdef _WIN32
    EnterCriticalSection(&m->cs);
#else
    pthread_mutex_lock(&m->mtx);
#endif
}

void chronos_mutex_unlock(ChronosMutex *m) {
#ifdef _WIN32
    LeaveCriticalSection(&m->cs);
#else
    pthread_mutex_unlock(&m->mtx);
#endif
}

double chronos_now_us(void) {
#ifdef _WIN32
    LARGE_INTEGER counter;
    if (g_qpc_freq_mhz <= 0.0) {
        LARGE_INTEGER freq;
        QueryPerformanceFrequency(&freq);
        g_qpc_freq_mhz = (double)freq.QuadPart / 1000000.0;
    }
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / g_qpc_freq_mhz;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000000.0 + (double)ts.tv_nsec / 1000.0;
#endif
}

uint64_t chronos_epoch_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER uli;
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* Windows epoch 1601 -> Unix epoch 1970 offset in 100-ns intervals */
    return (uint64_t)((uli.QuadPart - 116444736000000000ULL) / 10000ULL);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

void chronos_sleep_ms(unsigned int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    nanosleep(&req, NULL);
#endif
}

char *chronos_strdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s) + 1;
    char *copy = (char *)malloc(len);
    if (copy) {
        memcpy(copy, s, len);
    }
    return copy;
}

void chronos_strlcpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

void chronos_json_escape(const char *src, char *dst, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_size; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 2 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 2 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 2 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c < 0x20) {
            /* skip control characters */
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

bool chronos_parse_ipv4(const char *ip, uint32_t *out_val) {
    if (!ip || !out_val) return false;
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0;
    uint32_t cur = 0;
    int digits = 0;
    for (const char *p = ip; *p != '\0'; p++) {
        if (*p >= '0' && *p <= '9') {
            cur = cur * 10U + (uint32_t)(*p - '0');
            if (cur > 255U) return false;
            digits++;
        } else if (*p == '.') {
            if (digits == 0 || idx >= 3) return false;
            parts[idx++] = cur;
            cur = 0;
            digits = 0;
        } else {
            return false;
        }
    }
    if (digits == 0 || idx != 3) return false;
    parts[3] = cur;
    *out_val = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

typedef struct {
    ChronosThreadFn fn;
    void *arg;
} ThreadLaunchWrap;

#ifdef _WIN32
static unsigned __stdcall win_thread_trampoline(void *p) {
    ThreadLaunchWrap *w = (ThreadLaunchWrap *)p;
    ChronosThreadFn fn = w->fn;
    void *arg = w->arg;
    free(w);
    fn(arg);
    return 0;
}
#else
static void *posix_thread_trampoline(void *p) {
    ThreadLaunchWrap *w = (ThreadLaunchWrap *)p;
    ChronosThreadFn fn = w->fn;
    void *arg = w->arg;
    free(w);
    fn(arg);
    return NULL;
}
#endif

bool chronos_thread_spawn(ChronosThreadFn fn, void *arg) {
    ThreadLaunchWrap *w = (ThreadLaunchWrap *)malloc(sizeof(ThreadLaunchWrap));
    if (!w) return false;
    w->fn = fn;
    w->arg = arg;
#ifdef _WIN32
    uintptr_t handle = _beginthreadex(NULL, 0, win_thread_trampoline, w, 0, NULL);
    if (handle == 0) {
        free(w);
        return false;
    }
    CloseHandle((HANDLE)handle);
    return true;
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, posix_thread_trampoline, w) != 0) {
        free(w);
        return false;
    }
    pthread_detach(tid);
    return true;
#endif
}
