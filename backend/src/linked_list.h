#ifndef CHRONOS_LINKED_LIST_H
#define CHRONOS_LINKED_LIST_H

#include "common.h"

/* Unit I: Doubly Linked List for per-IP chronological event history */
typedef struct DLLNode {
    uint64_t timestamp_ms;
    char action[24];
    char endpoint[64];
    int severity;
    int risk_delta;
    struct DLLNode *prev;
    struct DLLNode *next;
} DLLNode;

typedef struct {
    DLLNode *head;
    DLLNode *tail;
    size_t count;
    size_t max_nodes;
    double last_op_us;
} DoublyLinkedList;

void dll_init(DoublyLinkedList *list, size_t max_nodes);
void dll_free(DoublyLinkedList *list);
void dll_append(DoublyLinkedList *list, uint64_t ts, const char *action, const char *endpoint, int severity, int risk_delta);

/* Unit I: Circular Linked List for round-robin sensor ingestion */
typedef struct CLLNode {
    char sensor_name[24];
    char region[16];
    uint64_t events_ingested;
    struct CLLNode *next;
} CLLNode;

typedef struct {
    CLLNode *head;
    CLLNode *cursor;
    size_t count;
    double last_op_us;
} CircularLinkedList;

void cll_init(CircularLinkedList *cll);
void cll_free(CircularLinkedList *cll);
void cll_add_sensor(CircularLinkedList *cll, const char *sensor_name, const char *region);
CLLNode *cll_next_sensor(CircularLinkedList *cll);

#endif /* CHRONOS_LINKED_LIST_H */
