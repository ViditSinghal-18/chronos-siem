#ifndef CHRONOS_HEAP_H
#define CHRONOS_HEAP_H

#include "common.h"

/* Unit V: Binary Max-Heap Priority Queue maintaining Top-K Threat Actors */
typedef struct {
    size_t slot_id;
    char ip[32];
    int risk_score;
    uint64_t failed_logins;
    uint64_t sig_hits;
    uint64_t last_seen_ms;
    bool is_blocked;
} HeapEntry;

typedef struct {
    HeapEntry *nodes;
    size_t *positions; /* session slot -> heap index + 1, zero means absent */
    size_t size;
    size_t capacity;
    uint64_t heap_ops;
    double last_op_us;
} MaxHeap;

bool heap_init(MaxHeap *h, size_t capacity);
void heap_free(MaxHeap *h);
void heap_clear(MaxHeap *h);
void heap_upsert(MaxHeap *h, const HeapEntry *entry);
size_t heap_top_k(const MaxHeap *h, HeapEntry *out, size_t k);

#endif /* CHRONOS_HEAP_H */
