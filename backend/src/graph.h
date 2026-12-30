#ifndef CHRONOS_GRAPH_H
#define CHRONOS_GRAPH_H

#include "common.h"

#define GRAPH_MAX_VERTICES 64

/* Unit V + Part B Advanced DS #4: Directed Adjacency-List Attack Graph + BFS/DFS + Tarjan SCC */
typedef struct EdgeNode {
    int target;
    int weight;
    bool is_lateral;
    char label[24];
    struct EdgeNode *next;
} EdgeNode;

typedef enum {
    VTYPE_HOST = 0,
    VTYPE_ATTACKER = 1,
    VTYPE_BOT_NODE = 2
} VertexType;

typedef struct {
    char name[32];
    VertexType type;
    int risk_score;
    int scc_id;
    bool in_cycle;
    EdgeNode *head;
} GraphVertex;

typedef struct {
    GraphVertex vertices[GRAPH_MAX_VERTICES];
    int vertex_count;
    int edge_count;
    int scc_count;
    int cyclic_scc_count;
    int bfs_reachable_last;
    int dfs_depth_last;
    double last_op_us;
} AttackGraph;

void graph_init(AttackGraph *g);
void graph_free(AttackGraph *g);
void graph_clear(AttackGraph *g);
int graph_ensure_vertex(AttackGraph *g, const char *name, VertexType type, int risk_score);
void graph_add_edge(AttackGraph *g, const char *src, VertexType src_type, int src_risk,
                    const char *dst, VertexType dst_type, int dst_risk,
                    const char *label, bool is_lateral);

/* Graph algorithms */
void graph_run_tarjan_scc(AttackGraph *g);
int graph_bfs_reachable(AttackGraph *g, const char *start_name, int *visited_order, int max_out);
int graph_dfs_depth(AttackGraph *g, const char *start_name);

#endif /* CHRONOS_GRAPH_H */
