#include "hash_table.h"
#include <stdlib.h>
#include <string.h>

static uint64_t hash_fnv1a(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t hash_djb2(const char *s) {
    uint64_t h = 5381ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = ((h << 5) + h) + (uint64_t)(*p);
    }
    return h;
}

bool ht_init(DoubleHashTable *ht, size_t prime_capacity) {
    if (!ht || prime_capacity < 17) return false;
    ht->slots = (HashSlot *)calloc(prime_capacity, sizeof(HashSlot));
    if (!ht->slots) return false;
    ht->capacity = prime_capacity;
    ht->count = 0;
    ht->collisions = 0;
    ht->total_lookups = 0;
    ht->last_op_us = 0.0;
    return true;
}

void ht_free(DoubleHashTable *ht) {
    if (!ht || !ht->slots) return;
    for (size_t i = 0; i < ht->capacity; i++) {
        if (ht->slots[i].state == SLOT_OCCUPIED) {
            dll_free(&ht->slots[i].data.history);
        }
    }
    free(ht->slots);
    ht->slots = NULL;
    ht->capacity = 0;
    ht->count = 0;
}

void ht_clear(DoubleHashTable *ht) {
    if (!ht || !ht->slots) return;
    for (size_t i = 0; i < ht->capacity; i++) {
        if (ht->slots[i].state == SLOT_OCCUPIED) {
            dll_free(&ht->slots[i].data.history);
        }
        ht->slots[i].state = SLOT_EMPTY;
    }
    ht->count = 0;
    ht->collisions = 0;
    ht->total_lookups = 0;
    ht->last_op_us = 0.0;
}

IPSession *ht_find(DoubleHashTable *ht, const char *ip) {
    if (!ht || !ht->slots || !ip) return NULL;
    double t0 = chronos_now_us();
    ht->total_lookups++;

    size_t h1 = (size_t)(hash_fnv1a(ip) % ht->capacity);
    size_t h2 = (size_t)(1ULL + (hash_djb2(ip) % (ht->capacity - 1)));

    for (size_t i = 0; i < ht->capacity; i++) {
        size_t idx = (h1 + i * h2) % ht->capacity;
        if (ht->slots[idx].state == SLOT_EMPTY) {
            ht->last_op_us = chronos_now_us() - t0;
            return NULL;
        }
        if (ht->slots[idx].state == SLOT_OCCUPIED && strcmp(ht->slots[idx].data.ip, ip) == 0) {
            ht->last_op_us = chronos_now_us() - t0;
            return &ht->slots[idx].data;
        }
    }
    ht->last_op_us = chronos_now_us() - t0;
    return NULL;
}

IPSession *ht_upsert(DoubleHashTable *ht, const char *ip, bool *created_new) {
    if (!ht || !ht->slots || !ip) return NULL;
    if (created_new) *created_new = false;
    double t0 = chronos_now_us();
    ht->total_lookups++;

    size_t h1 = (size_t)(hash_fnv1a(ip) % ht->capacity);
    size_t h2 = (size_t)(1ULL + (hash_djb2(ip) % (ht->capacity - 1)));
    size_t first_deleted = (size_t)-1;

    for (size_t i = 0; i < ht->capacity; i++) {
        size_t idx = (h1 + i * h2) % ht->capacity;
        HashSlot *slot = &ht->slots[idx];

        if (slot->state == SLOT_OCCUPIED) {
            if (strcmp(slot->data.ip, ip) == 0) {
                ht->last_op_us = chronos_now_us() - t0;
                return &slot->data;
            }
            /* Probe collision with another key */
            ht->collisions++;
        } else if (slot->state == SLOT_DELETED) {
            if (first_deleted == (size_t)-1) {
                first_deleted = idx;
            }
        } else {
            size_t target = (first_deleted != (size_t)-1) ? first_deleted : idx;
            HashSlot *ins = &ht->slots[target];
            memset(ins, 0, sizeof(*ins));
            ins->state = SLOT_OCCUPIED;
            ins->data.slot_id = (size_t)(ins - ht->slots);
            chronos_strlcpy(ins->data.ip, ip, sizeof(ins->data.ip));
            dll_init(&ins->data.history, 24);
            ht->count++;
            if (created_new) *created_new = true;
            ht->last_op_us = chronos_now_us() - t0;
            return &ins->data;
        }
    }

    if (first_deleted != (size_t)-1) {
        HashSlot *ins = &ht->slots[first_deleted];
        memset(ins, 0, sizeof(*ins));
        ins->state = SLOT_OCCUPIED;
        ins->data.slot_id = (size_t)(ins - ht->slots);
        chronos_strlcpy(ins->data.ip, ip, sizeof(ins->data.ip));
        dll_init(&ins->data.history, 24);
        ht->count++;
        if (created_new) *created_new = true;
        ht->last_op_us = chronos_now_us() - t0;
        return &ins->data;
    }

    ht->last_op_us = chronos_now_us() - t0;
    return NULL;
}

double ht_load_factor(const DoubleHashTable *ht) {
    if (!ht || ht->capacity == 0) return 0.0;
    return (double)ht->count / (double)ht->capacity;
}

size_t ht_total_history_nodes(const DoubleHashTable *ht) {
    if (!ht || !ht->slots) return 0;
    size_t total = 0;
    for (size_t i = 0; i < ht->capacity; i++) {
        if (ht->slots[i].state == SLOT_OCCUPIED) {
            total += ht->slots[i].data.history.count;
        }
    }
    return total;
}
