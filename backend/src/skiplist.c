#include "skiplist.h"
#include <stdlib.h>
#include <string.h>

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int random_level(SkipList *sl) {
    int lvl = 1;
    while ((xorshift32(&sl->rng_state) & 1U) != 0 && lvl < SKIPLIST_MAX_LEVEL) {
        lvl++;
    }
    return lvl;
}

static int cmp_key(uint64_t ts1, uint64_t id1, uint64_t ts2, uint64_t id2) {
    if (ts1 < ts2) return -1;
    if (ts1 > ts2) return 1;
    if (id1 < id2) return -1;
    if (id1 > id2) return 1;
    return 0;
}

bool skiplist_init(SkipList *sl, size_t max_alerts) {
    if (!sl) return false;
    sl->header = (SkipNode *)calloc(1, sizeof(SkipNode));
    if (!sl->header) return false;
    sl->header->level = SKIPLIST_MAX_LEVEL;
    sl->current_level = 1;
    sl->node_count = 0;
    sl->max_alerts = max_alerts > 0 ? max_alerts : 256;
    sl->comparisons = 0;
    sl->rng_state = 0xC0FFEE42U;
    sl->last_op_us = 0.0;
    return true;
}

void skiplist_free(SkipList *sl) {
    if (!sl || !sl->header) return;
    SkipNode *cur = sl->header->forward[0];
    while (cur) {
        SkipNode *next = cur->forward[0];
        free(cur);
        cur = next;
    }
    free(sl->header);
    sl->header = NULL;
    sl->node_count = 0;
    sl->current_level = 1;
}

void skiplist_clear(SkipList *sl) {
    if (!sl || !sl->header) return;
    SkipNode *cur = sl->header->forward[0];
    while (cur) {
        SkipNode *next = cur->forward[0];
        free(cur);
        cur = next;
    }
    memset(sl->header->forward, 0, sizeof(sl->header->forward));
    sl->current_level = 1;
    sl->node_count = 0;
    sl->comparisons = 0;
    sl->last_op_us = 0.0;
}

static void skiplist_pop_oldest(SkipList *sl) {
    SkipNode *oldest = sl->header->forward[0];
    if (!oldest) return;
    for (int i = 0; i < sl->current_level; i++) {
        if (sl->header->forward[i] == oldest) {
            sl->header->forward[i] = oldest->forward[i];
        }
    }
    free(oldest);
    sl->node_count--;
    while (sl->current_level > 1 && sl->header->forward[sl->current_level - 1] == NULL) {
        sl->current_level--;
    }
}

void skiplist_insert(SkipList *sl, const SecurityAlert *alert) {
    if (!sl || !sl->header || !alert) return;
    double t0 = chronos_now_us();

    SkipNode *update[SKIPLIST_MAX_LEVEL];
    memset(update, 0, sizeof(update));
    SkipNode *x = sl->header;

    for (int i = sl->current_level - 1; i >= 0; i--) {
        while (x->forward[i] != NULL) {
            sl->comparisons++;
            if (cmp_key(x->forward[i]->timestamp_ms, x->forward[i]->alert_id,
                        alert->timestamp_ms, alert->alert_id) < 0) {
                x = x->forward[i];
            } else {
                break;
            }
        }
        update[i] = x;
    }

    int lvl = random_level(sl);
    if (lvl > sl->current_level) {
        for (int i = sl->current_level; i < lvl; i++) {
            update[i] = sl->header;
        }
        sl->current_level = lvl;
    }

    SkipNode *node = (SkipNode *)calloc(1, sizeof(SkipNode));
    if (!node) return;
    node->timestamp_ms = alert->timestamp_ms;
    node->alert_id = alert->alert_id;
    node->alert = *alert;
    node->level = lvl;

    for (int i = 0; i < lvl; i++) {
        node->forward[i] = update[i]->forward[i];
        update[i]->forward[i] = node;
    }
    sl->node_count++;

    while (sl->node_count > sl->max_alerts) {
        skiplist_pop_oldest(sl);
    }

    sl->last_op_us = chronos_now_us() - t0;
}

size_t skiplist_range_lookup(SkipList *sl, uint64_t min_ts, uint64_t max_ts, SecurityAlert *out, size_t max_out) {
    if (!sl || !sl->header || !out || max_out == 0) return 0;
    double t0 = chronos_now_us();

    SkipNode *x = sl->header;
    for (int i = sl->current_level - 1; i >= 0; i--) {
        while (x->forward[i] != NULL && x->forward[i]->timestamp_ms < min_ts) {
            sl->comparisons++;
            x = x->forward[i];
        }
    }
    x = x->forward[0];

    size_t count = 0;
    while (x != NULL && x->timestamp_ms <= max_ts && count < max_out) {
        sl->comparisons++;
        out[count++] = x->alert;
        x = x->forward[0];
    }

    sl->last_op_us = chronos_now_us() - t0;
    return count;
}

size_t skiplist_get_latest(const SkipList *sl, SecurityAlert *out, size_t max_out) {
    if (!sl || !sl->header || !out || max_out == 0 || sl->node_count == 0) return 0;

    size_t skip = (sl->node_count > max_out) ? (sl->node_count - max_out) : 0;
    const SkipNode *cur = sl->header->forward[0];
    for (size_t i = 0; i < skip && cur; i++) {
        cur = cur->forward[0];
    }

    SecurityAlert tmp[64];
    size_t cap = max_out < 64 ? max_out : 64;
    size_t n = 0;
    while (cur && n < cap) {
        tmp[n++] = cur->alert;
        cur = cur->forward[0];
    }

    /* Reverse so newest is first */
    for (size_t i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    return n;
}
