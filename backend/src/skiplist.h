#ifndef CHRONOS_SKIPLIST_H
#define CHRONOS_SKIPLIST_H

#include "common.h"

#define SKIPLIST_MAX_LEVEL 8

/* Part B Advanced DS #3: Multi-level Probabilistic Skip List indexing high-severity alerts */
typedef struct {
    uint64_t alert_id;
    uint64_t timestamp_ms;
    char src_ip[32];
    char dst_host[32];
    char rule_name[48];
    int severity;
    int risk_score;
    char summary[96];
} SecurityAlert;

typedef struct SkipNode {
    uint64_t timestamp_ms;
    uint64_t alert_id;
    SecurityAlert alert;
    int level;
    struct SkipNode *forward[SKIPLIST_MAX_LEVEL];
} SkipNode;

typedef struct {
    SkipNode *header;
    int current_level;
    size_t node_count;
    size_t max_alerts;
    uint64_t comparisons;
    uint32_t rng_state;
    double last_op_us;
} SkipList;

bool skiplist_init(SkipList *sl, size_t max_alerts);
void skiplist_free(SkipList *sl);
void skiplist_clear(SkipList *sl);
void skiplist_insert(SkipList *sl, const SecurityAlert *alert);
size_t skiplist_range_lookup(SkipList *sl, uint64_t min_ts, uint64_t max_ts, SecurityAlert *out, size_t max_out);
size_t skiplist_get_latest(const SkipList *sl, SecurityAlert *out, size_t max_out);

#endif /* CHRONOS_SKIPLIST_H */
