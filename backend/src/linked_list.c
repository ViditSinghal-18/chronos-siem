#include "linked_list.h"
#include <stdlib.h>

void dll_init(DoublyLinkedList *list, size_t max_nodes) {
    if (!list) return;
    list->head = NULL;
    list->tail = NULL;
    list->count = 0;
    list->max_nodes = max_nodes > 0 ? max_nodes : 32;
    list->last_op_us = 0.0;
}

void dll_free(DoublyLinkedList *list) {
    if (!list) return;
    DLLNode *cur = list->head;
    while (cur) {
        DLLNode *next = cur->next;
        free(cur);
        cur = next;
    }
    list->head = NULL;
    list->tail = NULL;
    list->count = 0;
}

void dll_append(DoublyLinkedList *list, uint64_t ts, const char *action, const char *endpoint, int severity, int risk_delta) {
    if (!list) return;
    double t0 = chronos_now_us();

    DLLNode *node = (DLLNode *)calloc(1, sizeof(DLLNode));
    if (!node) return;
    node->timestamp_ms = ts;
    chronos_strlcpy(node->action, action, sizeof(node->action));
    chronos_strlcpy(node->endpoint, endpoint, sizeof(node->endpoint));
    node->severity = severity;
    node->risk_delta = risk_delta;

    if (!list->tail) {
        list->head = node;
        list->tail = node;
    } else {
        node->prev = list->tail;
        list->tail->next = node;
        list->tail = node;
    }
    list->count++;

    while (list->count > list->max_nodes && list->head) {
        DLLNode *old = list->head;
        list->head = old->next;
        if (list->head) {
            list->head->prev = NULL;
        } else {
            list->tail = NULL;
        }
        free(old);
        list->count--;
    }

    list->last_op_us = chronos_now_us() - t0;
}

void cll_init(CircularLinkedList *cll) {
    if (!cll) return;
    cll->head = NULL;
    cll->cursor = NULL;
    cll->count = 0;
    cll->last_op_us = 0.0;
}

void cll_free(CircularLinkedList *cll) {
    if (!cll || !cll->head) return;
    CLLNode *cur = cll->head->next;
    while (cur && cur != cll->head) {
        CLLNode *next = cur->next;
        free(cur);
        cur = next;
    }
    free(cll->head);
    cll->head = NULL;
    cll->cursor = NULL;
    cll->count = 0;
}

void cll_add_sensor(CircularLinkedList *cll, const char *sensor_name, const char *region) {
    if (!cll) return;
    CLLNode *node = (CLLNode *)calloc(1, sizeof(CLLNode));
    if (!node) return;
    chronos_strlcpy(node->sensor_name, sensor_name, sizeof(node->sensor_name));
    chronos_strlcpy(node->region, region, sizeof(node->region));
    node->events_ingested = 0;

    if (!cll->head) {
        cll->head = node;
        node->next = node;
        cll->cursor = node;
    } else {
        CLLNode *tail = cll->head;
        while (tail->next != cll->head) {
            tail = tail->next;
        }
        tail->next = node;
        node->next = cll->head;
    }
    cll->count++;
}

CLLNode *cll_next_sensor(CircularLinkedList *cll) {
    if (!cll || !cll->cursor) return NULL;
    double t0 = chronos_now_us();
    CLLNode *selected = cll->cursor;
    selected->events_ingested++;
    cll->cursor = cll->cursor->next;
    cll->last_op_us = chronos_now_us() - t0;
    return selected;
}
