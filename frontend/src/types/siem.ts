export interface SiemKpis {
  total_events: number;
  total_anomalies: number;
  events_per_sec: number;
  blocked_ips: number;
  max_fail_velocity: number;
  pipeline_us: number;
  active_ips: number;
}

export interface LogEntry {
  id: number;
  ts: number;
  src_ip: string;
  dst_host: string;
  username: string;
  endpoint: string;
  payload: string;
  action: string;
  sensor: string;
  signature: string;
  severity: number;
  risk_delta: number;
  anomaly: boolean;
}

export interface TopAttacker {
  ip: string;
  risk_score: number;
  failed_logins: number;
  sig_hits: number;
  blocked: boolean;
}

export interface QuarantineNode {
  ip: string;
  reason: string;
  risk_score: number;
  blocked_at_ms: number;
  color: 'RED' | 'BLACK';
  depth: number;
}

export interface SegBucket {
  sec: number;
  total: number;
  anomalies: number;
  max_risk: number;
}

export interface SecurityAlert {
  id: number;
  ts: number;
  src_ip: string;
  dst_host: string;
  rule: string;
  severity: number;
  risk_score: number;
  summary: string;
}

export interface GraphNode {
  id: string;
  type: 'HOST' | 'ATTACKER' | 'BOT_NODE';
  risk: number;
  scc_id: number;
  in_cycle: boolean;
}

export interface GraphEdge {
  source: string;
  target: string;
  weight: number;
  label: string;
  lateral: boolean;
}

export interface SensorNode {
  name: string;
  region: string;
  events: number;
  active: boolean;
}

export interface DsaXRayTelemetry {
  ring_buffer: {
    count: number;
    capacity: number;
    total_enqueued: number;
    overwrites: number;
    last_op_us: number;
    deque_size: number;
    deque_max: number;
  };
  linked_lists: {
    dll_total_nodes: number;
    cll_sensors: number;
    dll_last_us: number;
    cll_last_us: number;
  };
  stack_expr: {
    undo_depth: number;
    redo_depth: number;
    last_op_us: number;
  };
  hash_table: {
    count: number;
    capacity: number;
    collisions: number;
    lookups: number;
    load_factor: number;
    last_op_us: number;
  };
  trie: {
    nodes: number;
    patterns: number;
    hits: number;
    last_hit: string;
    last_op_us: number;
  };
  max_heap: {
    size: number;
    capacity: number;
    ops: number;
    last_op_us: number;
  };
  rbtree: {
    nodes: number;
    red: number;
    black: number;
    black_height: number;
    height: number;
    rotations: number;
    last_op_us: number;
  };
  segtree: {
    window: number;
    queries: number;
    last_op_us: number;
  };
  skiplist: {
    nodes: number;
    levels: number;
    max_levels: number;
    comparisons: number;
    last_op_us: number;
  };
  graph: {
    vertices: number;
    edges: number;
    scc_count: number;
    botnet_rings: number;
    bfs_reachable: number;
    dfs_depth: number;
    last_op_us: number;
  };
}

export interface SiemState {
  status: string;
  timestamp_ms: number;
  active_mode: string;
  kpis: SiemKpis;
  logs: LogEntry[];
  top_attackers: TopAttacker[];
  quarantine: QuarantineNode[];
  segtree_buckets: SegBucket[];
  alerts: SecurityAlert[];
  graph: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  sensors: SensorNode[];
  dsa_xray: DsaXRayTelemetry;
}

export interface RangeQueryResponse {
  ok: boolean;
  start: number;
  end: number;
  total_events: number;
  anomaly_events: number;
  max_risk: number;
  avg_risk: number;
  nodes_visited: number;
  latency_us: number;
}

export interface RuleEvalMatch {
  ip: string;
  fails: number;
  risk: number;
  hits: number;
  total: number;
  blocked: boolean;
}

export interface RuleEvalResponse {
  ok: boolean;
  error?: string;
  postfix?: string;
  preorder?: string;
  inorder?: string;
  tree_nodes?: number;
  compile_us?: number;
  eval_us?: number;
  match_count?: number;
  matches?: RuleEvalMatch[];
}
