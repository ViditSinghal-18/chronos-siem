#ifndef CHRONOS_HASH_TABLE_H
#define CHRONOS_HASH_TABLE_H

#include "common.h"
#include "linked_list.h"

/* Unit V: Open-addressing Double Hashing table mapping IPv4 -> IPSession */
typedef enum {
    SLOT_EMPTY = 0,
    SLOT_OCCUPIED = 1,
    SLOT_DELETED = 2
} HashSlotState;

typedef struct {
    size_t slot_id; /* Stable until the table is cleared. */
    size_t recent_failures;
    char ip[32];
    uint64_t total_events;
    uint64_t failed_logins;
    uint64_t success_logins;
    uint64_t sig_hits;
    int risk_score;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;
    bool is_blocked;
    char last_endpoint[64];
    char last_username[32];
    char last_dst[32];
    DoublyLinkedList history;
} IPSession;

typedef struct {
    HashSlotState state;
    IPSession data;
} HashSlot;

typedef struct {
    HashSlot *slots;
    size_t capacity;       /* Prime capacity for double hashing */
    size_t count;
    uint64_t collisions;
    uint64_t total_lookups;
    double last_op_us;
} DoubleHashTable;

bool ht_init(DoubleHashTable *ht, size_t prime_capacity);
void ht_free(DoubleHashTable *ht);
void ht_clear(DoubleHashTable *ht);
IPSession *ht_upsert(DoubleHashTable *ht, const char *ip, bool *created_new);
IPSession *ht_find(DoubleHashTable *ht, const char *ip);
double ht_load_factor(const DoubleHashTable *ht);
size_t ht_total_history_nodes(const DoubleHashTable *ht);

#endif /* CHRONOS_HASH_TABLE_H */
