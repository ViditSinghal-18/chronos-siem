#include "rbtree.h"
#include <stdlib.h>
#include <string.h>

static uint32_t ip_to_key(const char *ip) {
    uint32_t v = 0;
    if (chronos_parse_ipv4(ip, &v)) return v;
    /* Fallback FNV hash if non-standard string */
    uint32_t h = 2166136261U;
    for (const unsigned char *p = (const unsigned char *)ip; *p; p++) {
        h ^= *p;
        h *= 16777619U;
    }
    return h;
}

static int cmp_ip_key(uint32_t ka, const char *sa, uint32_t kb, const char *sb) {
    if (ka < kb) return -1;
    if (ka > kb) return 1;
    return strcmp(sa, sb);
}

static void rb_free_subtree(RBTree *t, RBNode *n) {
    if (!n || n == t->nil) return;
    rb_free_subtree(t, n->left);
    rb_free_subtree(t, n->right);
    free(n);
}

bool rb_init(RBTree *t) {
    if (!t) return false;
    t->nil = (RBNode *)calloc(1, sizeof(RBNode));
    if (!t->nil) return false;
    t->nil->color = RB_BLACK;
    t->nil->left = t->nil;
    t->nil->right = t->nil;
    t->nil->parent = t->nil;
    t->root = t->nil;
    t->node_count = 0;
    t->rotations = 0;
    t->last_op_us = 0.0;
    return true;
}

void rb_free(RBTree *t) {
    if (!t) return;
    rb_free_subtree(t, t->root);
    free(t->nil);
    t->nil = NULL;
    t->root = NULL;
    t->node_count = 0;
}

void rb_clear(RBTree *t) {
    if (!t || !t->nil) return;
    rb_free_subtree(t, t->root);
    t->root = t->nil;
    t->node_count = 0;
    t->rotations = 0;
    t->last_op_us = 0.0;
}

static void left_rotate(RBTree *t, RBNode *x) {
    RBNode *y = x->right;
    x->right = y->left;
    if (y->left != t->nil) {
        y->left->parent = x;
    }
    y->parent = x->parent;
    if (x->parent == t->nil) {
        t->root = y;
    } else if (x == x->parent->left) {
        x->parent->left = y;
    } else {
        x->parent->right = y;
    }
    y->left = x;
    x->parent = y;
    t->rotations++;
}

static void right_rotate(RBTree *t, RBNode *y) {
    RBNode *x = y->left;
    y->left = x->right;
    if (x->right != t->nil) {
        x->right->parent = y;
    }
    x->parent = y->parent;
    if (y->parent == t->nil) {
        t->root = x;
    } else if (y == y->parent->right) {
        y->parent->right = x;
    } else {
        y->parent->left = x;
    }
    x->right = y;
    y->parent = x;
    t->rotations++;
}

static void rb_insert_fixup(RBTree *t, RBNode *z) {
    while (z->parent->color == RB_RED) {
        if (z->parent == z->parent->parent->left) {
            RBNode *y = z->parent->parent->right;
            if (y->color == RB_RED) {
                z->parent->color = RB_BLACK;
                y->color = RB_BLACK;
                z->parent->parent->color = RB_RED;
                z = z->parent->parent;
            } else {
                if (z == z->parent->right) {
                    z = z->parent;
                    left_rotate(t, z);
                }
                z->parent->color = RB_BLACK;
                z->parent->parent->color = RB_RED;
                right_rotate(t, z->parent->parent);
            }
        } else {
            RBNode *y = z->parent->parent->left;
            if (y->color == RB_RED) {
                z->parent->color = RB_BLACK;
                y->color = RB_BLACK;
                z->parent->parent->color = RB_RED;
                z = z->parent->parent;
            } else {
                if (z == z->parent->left) {
                    z = z->parent;
                    right_rotate(t, z);
                }
                z->parent->color = RB_BLACK;
                z->parent->parent->color = RB_RED;
                left_rotate(t, z->parent->parent);
            }
        }
    }
    t->root->color = RB_BLACK;
}

static RBNode *rb_find_node(const RBTree *t, const char *ip) {
    uint32_t key = ip_to_key(ip);
    RBNode *cur = t->root;
    while (cur != t->nil) {
        int c = cmp_ip_key(key, ip, cur->ip_key, cur->ip);
        if (c == 0) return cur;
        cur = (c < 0) ? cur->left : cur->right;
    }
    return t->nil;
}

bool rb_contains(const RBTree *t, const char *ip) {
    if (!t || !t->nil || !ip) return false;
    return rb_find_node(t, ip) != t->nil;
}

bool rb_insert(RBTree *t, const char *ip, const char *reason, int risk_score, uint64_t ts) {
    if (!t || !t->nil || !ip) return false;
    double t0 = chronos_now_us();

    uint32_t key = ip_to_key(ip);
    RBNode *y = t->nil;
    RBNode *x = t->root;

    while (x != t->nil) {
        y = x;
        int c = cmp_ip_key(key, ip, x->ip_key, x->ip);
        if (c == 0) {
            chronos_strlcpy(x->reason, reason ? reason : x->reason, sizeof(x->reason));
            x->risk_score = risk_score;
            t->last_op_us = chronos_now_us() - t0;
            return false; /* Already present */
        }
        x = (c < 0) ? x->left : x->right;
    }

    RBNode *z = (RBNode *)calloc(1, sizeof(RBNode));
    if (!z) return false;
    z->ip_key = key;
    chronos_strlcpy(z->ip, ip, sizeof(z->ip));
    chronos_strlcpy(z->reason, reason ? reason : "Policy quarantine", sizeof(z->reason));
    z->risk_score = risk_score;
    z->blocked_at_ms = ts;
    z->color = RB_RED;
    z->left = t->nil;
    z->right = t->nil;
    z->parent = y;

    if (y == t->nil) {
        t->root = z;
    } else if (cmp_ip_key(z->ip_key, z->ip, y->ip_key, y->ip) < 0) {
        y->left = z;
    } else {
        y->right = z;
    }

    rb_insert_fixup(t, z);
    t->node_count++;
    t->last_op_us = chronos_now_us() - t0;
    return true;
}

static void rb_transplant(RBTree *t, RBNode *u, RBNode *v) {
    if (u->parent == t->nil) {
        t->root = v;
    } else if (u == u->parent->left) {
        u->parent->left = v;
    } else {
        u->parent->right = v;
    }
    v->parent = u->parent;
}

static RBNode *rb_minimum(const RBTree *t, RBNode *x) {
    while (x->left != t->nil) {
        x = x->left;
    }
    return x;
}

static void rb_delete_fixup(RBTree *t, RBNode *x) {
    while (x != t->root && x->color == RB_BLACK) {
        if (x == x->parent->left) {
            RBNode *w = x->parent->right;
            if (w->color == RB_RED) {
                w->color = RB_BLACK;
                x->parent->color = RB_RED;
                left_rotate(t, x->parent);
                w = x->parent->right;
            }
            if (w->left->color == RB_BLACK && w->right->color == RB_BLACK) {
                w->color = RB_RED;
                x = x->parent;
            } else {
                if (w->right->color == RB_BLACK) {
                    w->left->color = RB_BLACK;
                    w->color = RB_RED;
                    right_rotate(t, w);
                    w = x->parent->right;
                }
                w->color = x->parent->color;
                x->parent->color = RB_BLACK;
                w->right->color = RB_BLACK;
                left_rotate(t, x->parent);
                x = t->root;
            }
        } else {
            RBNode *w = x->parent->left;
            if (w->color == RB_RED) {
                w->color = RB_BLACK;
                x->parent->color = RB_RED;
                right_rotate(t, x->parent);
                w = x->parent->left;
            }
            if (w->right->color == RB_BLACK && w->left->color == RB_BLACK) {
                w->color = RB_RED;
                x = x->parent;
            } else {
                if (w->left->color == RB_BLACK) {
                    w->right->color = RB_BLACK;
                    w->color = RB_RED;
                    left_rotate(t, w);
                    w = x->parent->left;
                }
                w->color = x->parent->color;
                x->parent->color = RB_BLACK;
                w->left->color = RB_BLACK;
                right_rotate(t, x->parent);
                x = t->root;
            }
        }
    }
    x->color = RB_BLACK;
}

bool rb_delete(RBTree *t, const char *ip) {
    if (!t || !t->nil || !ip) return false;
    double t0 = chronos_now_us();

    RBNode *z = rb_find_node(t, ip);
    if (z == t->nil) {
        t->last_op_us = chronos_now_us() - t0;
        return false;
    }

    RBNode *y = z;
    RBColor y_orig_color = y->color;
    RBNode *x;

    if (z->left == t->nil) {
        x = z->right;
        rb_transplant(t, z, z->right);
    } else if (z->right == t->nil) {
        x = z->left;
        rb_transplant(t, z, z->left);
    } else {
        y = rb_minimum(t, z->right);
        y_orig_color = y->color;
        x = y->right;
        if (y->parent == z) {
            x->parent = y;
        } else {
            rb_transplant(t, y, y->right);
            y->right = z->right;
            y->right->parent = y;
        }
        rb_transplant(t, z, y);
        y->left = z->left;
        y->left->parent = y;
        y->color = z->color;
    }

    free(z);
    if (y_orig_color == RB_BLACK) {
        rb_delete_fixup(t, x);
    }
    t->node_count--;
    t->last_op_us = chronos_now_us() - t0;
    return true;
}

static void rb_stats_walk(const RBTree *t, const RBNode *n, int depth,
                          size_t *reds, size_t *blacks, int *max_depth) {
    if (!n || n == t->nil) return;
    if (n->color == RB_RED) (*reds)++;
    else (*blacks)++;
    if (depth > *max_depth) *max_depth = depth;
    rb_stats_walk(t, n->left, depth + 1, reds, blacks, max_depth);
    rb_stats_walk(t, n->right, depth + 1, reds, blacks, max_depth);
}

void rb_stats(const RBTree *t, size_t *red_count, size_t *black_count, int *black_height, int *tree_height) {
    size_t r = 0, b = 0;
    int mh = 0, bh = 0;
    if (t && t->nil && t->root != t->nil) {
        rb_stats_walk(t, t->root, 1, &r, &b, &mh);
        const RBNode *cur = t->root;
        while (cur != t->nil) {
            if (cur->color == RB_BLACK) bh++;
            cur = cur->left;
        }
    }
    if (red_count) *red_count = r;
    if (black_count) *black_count = b;
    if (black_height) *black_height = bh;
    if (tree_height) *tree_height = mh;
}

static void rb_export_walk(const RBTree *t, const RBNode *n, int depth,
                           RBFlatNode *out, size_t max_out, size_t *idx) {
    if (!n || n == t->nil || *idx >= max_out) return;
    rb_export_walk(t, n->left, depth + 1, out, max_out, idx);
    if (*idx < max_out) {
        RBFlatNode *dst = &out[*idx];
        chronos_strlcpy(dst->ip, n->ip, sizeof(dst->ip));
        chronos_strlcpy(dst->reason, n->reason, sizeof(dst->reason));
        dst->risk_score = n->risk_score;
        dst->blocked_at_ms = n->blocked_at_ms;
        dst->is_red = (n->color == RB_RED);
        dst->depth = depth;
        (*idx)++;
    }
    rb_export_walk(t, n->right, depth + 1, out, max_out, idx);
}

size_t rb_inorder_export(const RBTree *t, RBFlatNode *out, size_t max_out) {
    if (!t || !t->nil || !out || max_out == 0) return 0;
    size_t idx = 0;
    rb_export_walk(t, t->root, 1, out, max_out, &idx);
    return idx;
}
