#ifndef CHRONOS_RBTREE_H
#define CHRONOS_RBTREE_H

#include "common.h"

/* Part B Advanced DS #1: Full Red-Black Tree storing quarantined/blocked IPs */
typedef enum {
    RB_RED = 0,
    RB_BLACK = 1
} RBColor;

typedef struct RBNode {
    uint32_t ip_key;
    char ip[32];
    char reason[64];
    int risk_score;
    uint64_t blocked_at_ms;
    RBColor color;
    struct RBNode *left;
    struct RBNode *right;
    struct RBNode *parent;
} RBNode;

typedef struct {
    RBNode *root;
    RBNode *nil; /* Sentinel NIL node (always RB_BLACK) */
    size_t node_count;
    uint64_t rotations;
    double last_op_us;
} RBTree;

typedef struct {
    char ip[32];
    char reason[64];
    int risk_score;
    uint64_t blocked_at_ms;
    bool is_red;
    int depth;
} RBFlatNode;

bool rb_init(RBTree *t);
void rb_free(RBTree *t);
void rb_clear(RBTree *t);
bool rb_insert(RBTree *t, const char *ip, const char *reason, int risk_score, uint64_t ts);
bool rb_delete(RBTree *t, const char *ip);
bool rb_contains(const RBTree *t, const char *ip);

/* Telemetry & export */
void rb_stats(const RBTree *t, size_t *red_count, size_t *black_count, int *black_height, int *tree_height);
size_t rb_inorder_export(const RBTree *t, RBFlatNode *out, size_t max_out);

#endif /* CHRONOS_RBTREE_H */
