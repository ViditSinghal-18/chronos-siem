#ifndef CHRONOS_SEGTREE_H
#define CHRONOS_SEGTREE_H

#include "common.h"

#define SEGTREE_WINDOW 60

/* Part B Advanced DS #2: Segment Tree over a 60-second rolling timeline */
typedef struct {
    int total_events;
    int anomaly_events;
    int max_risk;
    int risk_sum;
} SegBucket;

typedef struct {
    SegBucket leaves[SEGTREE_WINDOW];
    SegBucket tree[4 * SEGTREE_WINDOW];
    int oldest; /* Physical index of logical bucket zero. */
    uint64_t current_sec;
    uint64_t total_queries;
    double last_op_us;
} SegTree;

typedef struct {
    int start_sec;
    int end_sec;
    int total_events;
    int anomaly_events;
    int max_risk;
    double avg_risk;
    int nodes_visited;
    double latency_us;
} SegQueryResult;

const SegBucket *segtree_bucket(const SegTree *st, int logical);
void segtree_init(SegTree *st, uint64_t now_sec);
void segtree_advance_to(SegTree *st, uint64_t now_sec);
void segtree_record(SegTree *st, uint64_t now_sec, bool is_anomaly, int risk_score);
SegQueryResult segtree_query(SegTree *st, int start_idx, int end_idx);

#endif /* CHRONOS_SEGTREE_H */
