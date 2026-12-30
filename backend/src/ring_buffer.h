#ifndef CHRONOS_RING_BUFFER_H
#define CHRONOS_RING_BUFFER_H

#include "common.h"

/* Unit III: Fixed-capacity Circular Queue (Ring Buffer) for raw log ingestion */
typedef struct {
    LogEvent *items;
    size_t capacity;
    size_t head;
    size_t tail;
    size_t count;
    uint64_t total_enqueued;
    uint64_t overwrites;
    double last_op_us;
} RingBuffer;

bool ring_init(RingBuffer *rb, size_t capacity);
void ring_free(RingBuffer *rb);
void ring_clear(RingBuffer *rb);
void ring_push(RingBuffer *rb, const LogEvent *ev);
/* Copies up to max_out items ordered newest-first; returns count copied */
size_t ring_get_recent(const RingBuffer *rb, LogEvent *out, size_t max_out);

/* Unit III: Sliding-Window Monotonic Deque for max failed-login velocity */
typedef struct {
    uint64_t timestamp_ms;
    int value;
} DequeEntry;

typedef struct {
    DequeEntry *buf;
    size_t capacity;
    size_t front;
    size_t back;
    size_t count;
    uint64_t window_ms;
    double last_op_us;
} MonotonicDeque;

bool dq_init(MonotonicDeque *dq, size_t capacity, uint64_t window_ms);
void dq_free(MonotonicDeque *dq);
void dq_clear(MonotonicDeque *dq);
void dq_push(MonotonicDeque *dq, uint64_t timestamp_ms, int value);
void dq_evict_expired(MonotonicDeque *dq, uint64_t now_ms);
int dq_max(const MonotonicDeque *dq);

#endif /* CHRONOS_RING_BUFFER_H */
