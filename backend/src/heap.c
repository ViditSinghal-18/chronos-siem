#include "heap.h"
#include <stdlib.h>
#include <string.h>

static int entry_cmp(const HeapEntry *a, const HeapEntry *b) {
    if (a->risk_score != b->risk_score) {
        return a->risk_score - b->risk_score;
    }
    if (a->failed_logins != b->failed_logins) {
        return a->failed_logins > b->failed_logins ? 1 : -1;
    }
    if (a->last_seen_ms != b->last_seen_ms) return a->last_seen_ms > b->last_seen_ms ? 1 : -1;
    return strcmp(a->ip, b->ip);
}

static void swap_entries(MaxHeap *h, HeapEntry *a, HeapEntry *b) {
    HeapEntry tmp = *a;
    *a = *b;
    *b = tmp;
    if (h->positions) {
        h->positions[a->slot_id] = (size_t)(a - h->nodes) + 1;
        h->positions[b->slot_id] = (size_t)(b - h->nodes) + 1;
    }
}

static void sift_up(MaxHeap *h, size_t idx) {
    while (idx > 0) {
        size_t parent = (idx - 1) / 2;
        if (entry_cmp(&h->nodes[idx], &h->nodes[parent]) > 0) {
            swap_entries(h, &h->nodes[idx], &h->nodes[parent]);
            idx = parent;
        } else {
            break;
        }
    }
}

static void sift_down(MaxHeap *h, size_t idx) {
    while (true) {
        size_t left = 2 * idx + 1;
        size_t right = 2 * idx + 2;
        size_t largest = idx;

        if (left < h->size && entry_cmp(&h->nodes[left], &h->nodes[largest]) > 0) {
            largest = left;
        }
        if (right < h->size && entry_cmp(&h->nodes[right], &h->nodes[largest]) > 0) {
            largest = right;
        }
        if (largest != idx) {
            swap_entries(h, &h->nodes[idx], &h->nodes[largest]);
            idx = largest;
        } else {
            break;
        }
    }
}

bool heap_init(MaxHeap *h, size_t capacity) {
    if (!h || capacity == 0) return false;
    h->nodes = (HeapEntry *)calloc(capacity, sizeof(HeapEntry));
    h->positions = calloc(capacity, sizeof(*h->positions));
    if (!h->nodes || !h->positions) {
        heap_free(h);
        return false;
    }
    h->size = 0;
    h->capacity = capacity;
    h->heap_ops = 0;
    h->last_op_us = 0.0;
    return true;
}

void heap_free(MaxHeap *h) {
    if (!h) return;
    free(h->positions);
    h->positions = NULL;
    free(h->nodes);
    h->nodes = NULL;
    h->size = 0;
    h->capacity = 0;
}

void heap_clear(MaxHeap *h) {
    if (!h) return;
    if (h->positions) memset(h->positions, 0, h->capacity * sizeof(*h->positions));
    h->size = 0;
    h->heap_ops = 0;
    h->last_op_us = 0.0;
}

void heap_upsert(MaxHeap *h, const HeapEntry *entry) {
    if (!h || !h->nodes || !entry) return;
    double t0 = chronos_now_us();

    /* One position per session. Capacity matches the hash table. */
    if (entry->slot_id >= h->capacity) return;
    size_t pos = h->positions[entry->slot_id];
    if (!pos) {
        size_t i = h->size++;
        h->nodes[i] = *entry;
        h->positions[entry->slot_id] = i + 1;
        sift_up(h, i);
    } else {
        size_t i = pos - 1;
        int change = entry_cmp(entry, &h->nodes[i]);
        h->nodes[i] = *entry;
        if (change > 0) sift_up(h, i);
        if (change < 0) sift_down(h, i);
    }
    h->heap_ops++;
    h->last_op_us = chronos_now_us() - t0;
}

size_t heap_top_k(const MaxHeap *h, HeapEntry *out, size_t k) {
    if (!h || !h->nodes || !out || k == 0 || h->size == 0) return 0;
    MaxHeap tmp = {0}; /* Snapshot swaps never change live positions. */
    tmp.nodes = (HeapEntry *)malloc(h->size * sizeof(HeapEntry));
    if (!tmp.nodes) return 0;
    memcpy(tmp.nodes, h->nodes, h->size * sizeof(HeapEntry));
    tmp.size = h->size;
    tmp.capacity = h->size;

    size_t count = 0;
    while (tmp.size > 0 && count < k) {
        out[count++] = tmp.nodes[0];
        tmp.nodes[0] = tmp.nodes[tmp.size - 1];
        tmp.size--;
        if (tmp.size > 0) {
            sift_down(&tmp, 0);
        }
    }
    free(tmp.nodes);
    return count;
}
