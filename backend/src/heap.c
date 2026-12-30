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
    return a->last_seen_ms >= b->last_seen_ms ? 1 : -1;
}

static void swap_entries(HeapEntry *a, HeapEntry *b) {
    HeapEntry tmp = *a;
    *a = *b;
    *b = tmp;
}

static void sift_up(MaxHeap *h, size_t idx) {
    while (idx > 0) {
        size_t parent = (idx - 1) / 2;
        if (entry_cmp(&h->nodes[idx], &h->nodes[parent]) > 0) {
            swap_entries(&h->nodes[idx], &h->nodes[parent]);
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
            swap_entries(&h->nodes[idx], &h->nodes[largest]);
            idx = largest;
        } else {
            break;
        }
    }
}

bool heap_init(MaxHeap *h, size_t capacity) {
    if (!h || capacity == 0) return false;
    h->nodes = (HeapEntry *)calloc(capacity, sizeof(HeapEntry));
    if (!h->nodes) return false;
    h->size = 0;
    h->capacity = capacity;
    h->heap_ops = 0;
    h->last_op_us = 0.0;
    return true;
}

void heap_free(MaxHeap *h) {
    if (!h) return;
    free(h->nodes);
    h->nodes = NULL;
    h->size = 0;
    h->capacity = 0;
}

void heap_clear(MaxHeap *h) {
    if (!h) return;
    h->size = 0;
    h->heap_ops = 0;
    h->last_op_us = 0.0;
}

void heap_upsert(MaxHeap *h, const HeapEntry *entry) {
    if (!h || !h->nodes || !entry) return;
    double t0 = chronos_now_us();

    for (size_t i = 0; i < h->size; i++) {
        if (strcmp(h->nodes[i].ip, entry->ip) == 0) {
            h->nodes[i] = *entry;
            sift_up(h, i);
            sift_down(h, i);
            h->heap_ops++;
            h->last_op_us = chronos_now_us() - t0;
            return;
        }
    }

    if (h->size < h->capacity) {
        h->nodes[h->size] = *entry;
        sift_up(h, h->size);
        h->size++;
        h->heap_ops++;
    } else {
        /* Find minimum leaf in second half and replace if new entry is higher priority */
        size_t min_idx = h->size / 2;
        for (size_t i = min_idx + 1; i < h->size; i++) {
            if (entry_cmp(&h->nodes[i], &h->nodes[min_idx]) < 0) {
                min_idx = i;
            }
        }
        if (entry_cmp(entry, &h->nodes[min_idx]) > 0) {
            h->nodes[min_idx] = *entry;
            sift_up(h, min_idx);
            h->heap_ops++;
        }
    }
    h->last_op_us = chronos_now_us() - t0;
}

size_t heap_top_k(const MaxHeap *h, HeapEntry *out, size_t k) {
    if (!h || !h->nodes || !out || k == 0 || h->size == 0) return 0;
    MaxHeap tmp;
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
