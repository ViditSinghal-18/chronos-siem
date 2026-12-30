#include "segtree.h"
#include <string.h>

static SegBucket merge_buckets(SegBucket a, SegBucket b) {
    SegBucket r;
    r.total_events = a.total_events + b.total_events;
    r.anomaly_events = a.anomaly_events + b.anomaly_events;
    r.max_risk = (a.max_risk > b.max_risk) ? a.max_risk : b.max_risk;
    r.risk_sum = a.risk_sum + b.risk_sum;
    return r;
}

static void build_tree(SegTree *st, int node, int l, int r) {
    if (l == r) {
        st->tree[node] = st->leaves[l];
        return;
    }
    int mid = (l + r) / 2;
    build_tree(st, 2 * node, l, mid);
    build_tree(st, 2 * node + 1, mid + 1, r);
    st->tree[node] = merge_buckets(st->tree[2 * node], st->tree[2 * node + 1]);
}

static void point_update(SegTree *st, int node, int l, int r, int pos) {
    if (l == r) {
        st->tree[node] = st->leaves[pos];
        return;
    }
    int mid = (l + r) / 2;
    if (pos <= mid) {
        point_update(st, 2 * node, l, mid, pos);
    } else {
        point_update(st, 2 * node + 1, mid + 1, r, pos);
    }
    st->tree[node] = merge_buckets(st->tree[2 * node], st->tree[2 * node + 1]);
}

static SegBucket query_node(const SegTree *st, int node, int l, int r, int ql, int qr, int *visited) {
    (*visited)++;
    if (ql <= l && r <= qr) {
        return st->tree[node];
    }
    int mid = (l + r) / 2;
    if (qr <= mid) {
        return query_node(st, 2 * node, l, mid, ql, qr, visited);
    }
    if (ql > mid) {
        return query_node(st, 2 * node + 1, mid + 1, r, ql, qr, visited);
    }
    SegBucket left_res = query_node(st, 2 * node, l, mid, ql, qr, visited);
    SegBucket right_res = query_node(st, 2 * node + 1, mid + 1, r, ql, qr, visited);
    return merge_buckets(left_res, right_res);
}

const SegBucket *segtree_bucket(const SegTree *st, int logical) {
    if (!st || logical < 0 || logical >= SEGTREE_WINDOW) return NULL;
    return &st->leaves[(st->oldest + logical) % SEGTREE_WINDOW];
}

void segtree_init(SegTree *st, uint64_t now_sec) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->current_sec = now_sec;
    build_tree(st, 1, 0, SEGTREE_WINDOW - 1);
}

void segtree_advance_to(SegTree *st, uint64_t now_sec) {
    if (!st || now_sec <= st->current_sec) return;
    uint64_t delta = now_sec - st->current_sec;
    if (delta >= SEGTREE_WINDOW) {
        memset(st->leaves, 0, sizeof(st->leaves));
        memset(st->tree, 0, sizeof(st->tree));
        st->oldest = 0;
    } else {
        while (delta--) {
            int expired = st->oldest;
            st->leaves[expired] = (SegBucket){0};
            point_update(st, 1, 0, SEGTREE_WINDOW - 1, expired);
            st->oldest = (expired + 1) % SEGTREE_WINDOW;
        }
    }
    st->current_sec = now_sec;
}

void segtree_record(SegTree *st, uint64_t now_sec, bool is_anomaly, int risk_score) {
    if (!st) return;
    double t0 = chronos_now_us();

    segtree_advance_to(st, now_sec);
    int idx = (st->oldest + SEGTREE_WINDOW - 1) % SEGTREE_WINDOW;
    st->leaves[idx].total_events++;
    if (is_anomaly) {
        st->leaves[idx].anomaly_events++;
    }
    if (risk_score > st->leaves[idx].max_risk) {
        st->leaves[idx].max_risk = risk_score;
    }
    st->leaves[idx].risk_sum += risk_score;

    point_update(st, 1, 0, SEGTREE_WINDOW - 1, idx);
    st->last_op_us = chronos_now_us() - t0;
}

SegQueryResult segtree_query(SegTree *st, int start_idx, int end_idx) {
    SegQueryResult res;
    memset(&res, 0, sizeof(res));
    if (!st) return res;

    if (start_idx < 0) start_idx = 0;
    if (start_idx >= SEGTREE_WINDOW) start_idx = SEGTREE_WINDOW - 1;
    if (end_idx < 0) end_idx = 0;
    if (end_idx >= SEGTREE_WINDOW) end_idx = SEGTREE_WINDOW - 1;
    if (start_idx > end_idx) {
        int tmp = start_idx;
        start_idx = end_idx;
        end_idx = tmp;
    }

    double t0 = chronos_now_us();
    int visited = 0;
    int lo = (st->oldest + start_idx) % SEGTREE_WINDOW;
    int hi = (st->oldest + end_idx) % SEGTREE_WINDOW;
    int last = SEGTREE_WINDOW - 1;
    SegBucket agg = query_node(st, 1, 0, last, lo, lo <= hi ? hi : last, &visited);
    if (lo > hi) {
        SegBucket tail = query_node(st, 1, 0, last, 0, hi, &visited);
        agg = merge_buckets(agg, tail);
    }
    double elapsed = chronos_now_us() - t0;

    st->total_queries++;
    st->last_op_us = elapsed;

    res.start_sec = start_idx;
    res.end_sec = end_idx;
    res.total_events = agg.total_events;
    res.anomaly_events = agg.anomaly_events;
    res.max_risk = agg.max_risk;
    res.avg_risk = agg.total_events > 0 ? ((double)agg.risk_sum / (double)agg.total_events) : 0.0;
    res.nodes_visited = visited;
    res.latency_us = elapsed;
    return res;
}
