#include "ring_buffer.h"
#include <stdlib.h>
#include <string.h>

bool ring_init(RingBuffer *rb, size_t capacity) {
    if (!rb || capacity == 0) return false;
    rb->items = (LogEvent *)calloc(capacity, sizeof(LogEvent));
    if (!rb->items) return false;
    rb->capacity = capacity;
    rb->head = 0;
    rb->tail = 0;
    rb->count = 0;
    rb->total_enqueued = 0;
    rb->overwrites = 0;
    rb->last_op_us = 0.0;
    return true;
}

void ring_free(RingBuffer *rb) {
    if (!rb) return;
    free(rb->items);
    rb->items = NULL;
    rb->capacity = 0;
    rb->head = 0;
    rb->tail = 0;
    rb->count = 0;
}

void ring_clear(RingBuffer *rb) {
    if (!rb) return;
    rb->head = 0;
    rb->tail = 0;
    rb->count = 0;
    rb->total_enqueued = 0;
    rb->overwrites = 0;
    rb->last_op_us = 0.0;
}

void ring_push(RingBuffer *rb, const LogEvent *ev) {
    if (!rb || !rb->items || !ev) return;
    double t0 = chronos_now_us();

    rb->items[rb->tail] = *ev;
    rb->tail = (rb->tail + 1) % rb->capacity;
    if (rb->count == rb->capacity) {
        rb->head = (rb->head + 1) % rb->capacity;
        rb->overwrites++;
    } else {
        rb->count++;
    }
    rb->total_enqueued++;
    rb->last_op_us = chronos_now_us() - t0;
}

size_t ring_get_recent(const RingBuffer *rb, LogEvent *out, size_t max_out) {
    if (!rb || !rb->items || !out || max_out == 0 || rb->count == 0) return 0;
    size_t n = rb->count < max_out ? rb->count : max_out;
    for (size_t i = 0; i < n; i++) {
        size_t idx = (rb->tail + rb->capacity - 1 - i) % rb->capacity;
        out[i] = rb->items[idx];
    }
    return n;
}

bool dq_init(MonotonicDeque *dq, size_t capacity, uint64_t window_ms) {
    if (!dq || capacity == 0) return false;
    dq->buf = (DequeEntry *)calloc(capacity, sizeof(DequeEntry));
    if (!dq->buf) return false;
    dq->capacity = capacity;
    dq->front = 0;
    dq->back = 0;
    dq->count = 0;
    dq->window_ms = window_ms;
    dq->last_op_us = 0.0;
    return true;
}

void dq_free(MonotonicDeque *dq) {
    if (!dq) return;
    free(dq->buf);
    dq->buf = NULL;
    dq->capacity = 0;
    dq->front = 0;
    dq->back = 0;
    dq->count = 0;
}

void dq_clear(MonotonicDeque *dq) {
    if (!dq) return;
    dq->front = 0;
    dq->back = 0;
    dq->count = 0;
    dq->last_op_us = 0.0;
}

static void dq_pop_front_internal(MonotonicDeque *dq) {
    if (dq->count == 0) return;
    dq->front = (dq->front + 1) % dq->capacity;
    dq->count--;
}

static void dq_pop_back_internal(MonotonicDeque *dq) {
    if (dq->count == 0) return;
    dq->back = (dq->back + dq->capacity - 1) % dq->capacity;
    dq->count--;
}

void dq_evict_expired(MonotonicDeque *dq, uint64_t now_ms) {
    if (!dq || !dq->buf) return;
    while (dq->count > 0) {
        if (now_ms > dq->window_ms && dq->buf[dq->front].timestamp_ms < now_ms - dq->window_ms) {
            dq_pop_front_internal(dq);
        } else {
            break;
        }
    }
}

void dq_push(MonotonicDeque *dq, uint64_t timestamp_ms, int value) {
    if (!dq || !dq->buf) return;
    double t0 = chronos_now_us();

    dq_evict_expired(dq, timestamp_ms);

    /* Maintain decreasing order from front to back */
    while (dq->count > 0) {
        size_t last_idx = (dq->back + dq->capacity - 1) % dq->capacity;
        if (dq->buf[last_idx].value <= value) {
            dq_pop_back_internal(dq);
        } else {
            break;
        }
    }

    if (dq->count == dq->capacity) {
        dq_pop_front_internal(dq);
    }

    dq->buf[dq->back].timestamp_ms = timestamp_ms;
    dq->buf[dq->back].value = value;
    dq->back = (dq->back + 1) % dq->capacity;
    dq->count++;

    dq->last_op_us = chronos_now_us() - t0;
}

int dq_max(const MonotonicDeque *dq) {
    if (!dq || !dq->buf || dq->count == 0) return 0;
    return dq->buf[dq->front].value;
}
