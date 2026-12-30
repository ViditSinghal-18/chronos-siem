#ifndef CHRONOS_SIEM_ENGINE_H
#define CHRONOS_SIEM_ENGINE_H

#include "common.h"
#include "ring_buffer.h"
#include "linked_list.h"
#include "stack_expr.h"
#include "hash_table.h"
#include "trie.h"
#include "heap.h"
#include "rbtree.h"
#include "segtree.h"
#include "skiplist.h"
#include "graph.h"

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} JsonBuf;

void jbuf_init(JsonBuf *jb, size_t initial_cap);
void jbuf_free(JsonBuf *jb);
void jbuf_appendf(JsonBuf *jb, const char *fmt, ...);

typedef struct {
    ChronosMutex lock;

    /* All 10 Mandatory Data Structures */
    RingBuffer ring_buffer;       /* 1a. Circular Queue */
    struct FailureStamp *first_failure, *last_failure;
    MonotonicDeque fail_deque;    /* 1b. Sliding-Window Monotonic Deque */
    CircularLinkedList sensors;   /* 2b. Circular Linked List (round-robin sensors) */
    ActionStack undo_stack;       /* 3a. Linked-list Stack (Undo) */
    ActionStack redo_stack;       /* 3b. Linked-list Stack (Redo) */
    DoubleHashTable ip_table;     /* 4.  Open-addressing Double Hashing (+ 2a. DLL per IP) */
    SignatureTrie sig_trie;       /* 5.  Trie for malicious signatures */
    MaxHeap top_k_heap;           /* 6.  Binary Max-Heap for Top-K threat actors */
    RBTree block_tree;            /* 7.  Red-Black Tree for quarantined IPs */
    SegTree seg_tree;             /* 8.  Segment Tree over 60s rolling timeline */
    SkipList alert_skiplist;      /* 9.  Multi-level Skip List for high-severity alerts */
    AttackGraph attack_graph;     /* 10. Directed Adjacency-List Graph + BFS/DFS + Tarjan SCC */

    /* Counters & telemetry */
    uint64_t next_event_id;
    uint64_t next_alert_id;
    uint64_t total_events;
    uint64_t total_anomalies;
    uint64_t start_epoch_ms;
    uint32_t rng_state;
    double last_pipeline_us;
    double last_dll_us;
    char active_mode[32];
} SiemEngine;

bool siem_init(SiemEngine *eng);
void siem_destroy(SiemEngine *eng);

void siem_tick_baseline(SiemEngine *eng);
void siem_simulate(SiemEngine *eng, const char *mode, JsonBuf *resp_out);
void siem_query_range(SiemEngine *eng, int start_sec, int end_sec, JsonBuf *resp_out);
void siem_eval_rule(SiemEngine *eng, const char *expr, JsonBuf *resp_out);
void siem_block_ip(SiemEngine *eng, const char *ip, const char *reason, JsonBuf *resp_out);
void siem_unblock_ip(SiemEngine *eng, const char *ip, JsonBuf *resp_out);
void siem_undo(SiemEngine *eng, JsonBuf *resp_out);
void siem_redo(SiemEngine *eng, JsonBuf *resp_out);
void siem_state_json(SiemEngine *eng, JsonBuf *out);

#endif /* CHRONOS_SIEM_ENGINE_H */
