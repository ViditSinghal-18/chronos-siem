#include "graph.h"
#include <stdlib.h>
#include <string.h>

void graph_init(AttackGraph *g) {
    if (!g) return;
    memset(g, 0, sizeof(*g));
}

void graph_free(AttackGraph *g) {
    graph_clear(g);
}

void graph_clear(AttackGraph *g) {
    if (!g) return;
    for (int i = 0; i < g->vertex_count; i++) {
        EdgeNode *e = g->vertices[i].head;
        while (e) {
            EdgeNode *next = e->next;
            free(e);
            e = next;
        }
        g->vertices[i].head = NULL;
    }
    memset(g, 0, sizeof(*g));
}

static int find_vertex(const AttackGraph *g, const char *name) {
    for (int i = 0; i < g->vertex_count; i++) {
        if (strcmp(g->vertices[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

int graph_ensure_vertex(AttackGraph *g, const char *name, VertexType type, int risk_score) {
    if (!g || !name || name[0] == '\0') return -1;
    int idx = find_vertex(g, name);
    if (idx >= 0) {
        if (risk_score > g->vertices[idx].risk_score) {
            g->vertices[idx].risk_score = risk_score;
        }
        if (type == VTYPE_BOT_NODE) {
            g->vertices[idx].type = VTYPE_BOT_NODE;
        }
        return idx;
    }

    if (g->vertex_count >= GRAPH_MAX_VERTICES) {
        /* Reuse lowest-risk non-host attacker slot if graph reaches cap */
        int victim = -1;
        int min_risk = 999999;
        for (int i = 0; i < g->vertex_count; i++) {
            if (g->vertices[i].type != VTYPE_HOST && !g->vertices[i].in_cycle &&
                g->vertices[i].risk_score < min_risk) {
                min_risk = g->vertices[i].risk_score;
                victim = i;
            }
        }
        if (victim < 0) return -1;
        /* Remove outgoing edges from victim and incoming edges pointing to victim */
        EdgeNode *e = g->vertices[victim].head;
        while (e) {
            EdgeNode *next = e->next;
            free(e);
            g->edge_count--;
            e = next;
        }
        g->vertices[victim].head = NULL;
        for (int i = 0; i < g->vertex_count; i++) {
            if (i == victim) continue;
            EdgeNode **pp = &g->vertices[i].head;
            while (*pp) {
                if ((*pp)->target == victim) {
                    EdgeNode *rem = *pp;
                    *pp = rem->next;
                    free(rem);
                    g->edge_count--;
                } else {
                    pp = &(*pp)->next;
                }
            }
        }
        idx = victim;
        memset(&g->vertices[idx], 0, sizeof(GraphVertex));
    } else {
        idx = g->vertex_count++;
    }

    chronos_strlcpy(g->vertices[idx].name, name, sizeof(g->vertices[idx].name));
    g->vertices[idx].type = type;
    g->vertices[idx].risk_score = risk_score;
    g->vertices[idx].scc_id = -1;
    g->vertices[idx].in_cycle = false;
    g->vertices[idx].head = NULL;
    return idx;
}

void graph_add_edge(AttackGraph *g, const char *src, VertexType src_type, int src_risk,
                    const char *dst, VertexType dst_type, int dst_risk,
                    const char *label, bool is_lateral) {
    if (!g || !src || !dst) return;
    double t0 = chronos_now_us();

    int u = graph_ensure_vertex(g, src, src_type, src_risk);
    int v = graph_ensure_vertex(g, dst, dst_type, dst_risk);
    if (u < 0 || v < 0) return;

    EdgeNode *e = g->vertices[u].head;
    while (e) {
        if (e->target == v) {
            e->weight++;
            if (is_lateral) e->is_lateral = true;
            if (label && label[0]) chronos_strlcpy(e->label, label, sizeof(e->label));
            g->last_op_us = chronos_now_us() - t0;
            return;
        }
        e = e->next;
    }

    EdgeNode *ne = (EdgeNode *)calloc(1, sizeof(EdgeNode));
    if (!ne) return;
    ne->target = v;
    ne->weight = 1;
    ne->is_lateral = is_lateral;
    chronos_strlcpy(ne->label, label ? label : "FLOW", sizeof(ne->label));
    ne->next = g->vertices[u].head;
    g->vertices[u].head = ne;
    g->edge_count++;

    g->last_op_us = chronos_now_us() - t0;
}

/* ---- Tarjan's Strongly Connected Components ---- */
typedef struct {
    int index[GRAPH_MAX_VERTICES];
    int lowlink[GRAPH_MAX_VERTICES];
    bool on_stack[GRAPH_MAX_VERTICES];
    int stack[GRAPH_MAX_VERTICES];
    int top;
    int cur_index;
    int scc_counter;
    int cyclic_count;
} TarjanState;

static void tarjan_dfs(AttackGraph *g, TarjanState *ts, int v) {
    ts->index[v] = ts->cur_index;
    ts->lowlink[v] = ts->cur_index;
    ts->cur_index++;
    ts->stack[ts->top++] = v;
    ts->on_stack[v] = true;

    for (EdgeNode *e = g->vertices[v].head; e != NULL; e = e->next) {
        int w = e->target;
        if (ts->index[w] == -1) {
            tarjan_dfs(g, ts, w);
            if (ts->lowlink[w] < ts->lowlink[v]) {
                ts->lowlink[v] = ts->lowlink[w];
            }
        } else if (ts->on_stack[w]) {
            if (ts->index[w] < ts->lowlink[v]) {
                ts->lowlink[v] = ts->index[w];
            }
        }
    }

    if (ts->lowlink[v] == ts->index[v]) {
        int comp[GRAPH_MAX_VERTICES];
        int comp_sz = 0;
        int w;
        do {
            w = ts->stack[--ts->top];
            ts->on_stack[w] = false;
            g->vertices[w].scc_id = ts->scc_counter;
            comp[comp_sz++] = w;
        } while (w != v);

        bool has_self_loop = false;
        if (comp_sz == 1) {
            for (EdgeNode *e = g->vertices[v].head; e != NULL; e = e->next) {
                if (e->target == v) {
                    has_self_loop = true;
                    break;
                }
            }
        }

        bool is_cycle = (comp_sz >= 2) || has_self_loop;
        if (is_cycle) {
            ts->cyclic_count++;
        }
        for (int i = 0; i < comp_sz; i++) {
            g->vertices[comp[i]].in_cycle = is_cycle;
        }
        ts->scc_counter++;
    }
}

void graph_run_tarjan_scc(AttackGraph *g) {
    if (!g) return;
    double t0 = chronos_now_us();

    TarjanState ts;
    for (int i = 0; i < GRAPH_MAX_VERTICES; i++) {
        ts.index[i] = -1;
        ts.lowlink[i] = 0;
        ts.on_stack[i] = false;
    }
    ts.top = 0;
    ts.cur_index = 0;
    ts.scc_counter = 0;
    ts.cyclic_count = 0;

    for (int i = 0; i < g->vertex_count; i++) {
        g->vertices[i].scc_id = -1;
        g->vertices[i].in_cycle = false;
    }

    for (int i = 0; i < g->vertex_count; i++) {
        if (ts.index[i] == -1) {
            tarjan_dfs(g, &ts, i);
        }
    }

    g->scc_count = ts.scc_counter;
    g->cyclic_scc_count = ts.cyclic_count;
    g->last_op_us = chronos_now_us() - t0;
}

int graph_bfs_reachable(AttackGraph *g, const char *start_name, int *visited_order, int max_out) {
    if (!g || !start_name) return 0;
    int start = find_vertex(g, start_name);
    if (start < 0) return 0;

    bool seen[GRAPH_MAX_VERTICES] = {false};
    int queue[GRAPH_MAX_VERTICES];
    int head = 0, tail = 0;

    seen[start] = true;
    queue[tail++] = start;
    int count = 0;

    while (head < tail) {
        int u = queue[head++];
        if (visited_order && count < max_out) {
            visited_order[count] = u;
        }
        count++;
        for (EdgeNode *e = g->vertices[u].head; e != NULL; e = e->next) {
            if (!seen[e->target]) {
                seen[e->target] = true;
                queue[tail++] = e->target;
            }
        }
    }
    g->bfs_reachable_last = count;
    return count;
}

static int dfs_visit(const AttackGraph *g, int u, bool *seen) {
    seen[u] = true;
    int max_d = 1;
    for (EdgeNode *e = g->vertices[u].head; e != NULL; e = e->next) {
        if (!seen[e->target]) {
            int d = 1 + dfs_visit(g, e->target, seen);
            if (d > max_d) max_d = d;
        }
    }
    return max_d;
}

int graph_dfs_depth(AttackGraph *g, const char *start_name) {
    if (!g || !start_name) return 0;
    int start = find_vertex(g, start_name);
    if (start < 0) return 0;
    bool seen[GRAPH_MAX_VERTICES] = {false};
    int d = dfs_visit(g, start, seen);
    g->dfs_depth_last = d;
    return d;
}
