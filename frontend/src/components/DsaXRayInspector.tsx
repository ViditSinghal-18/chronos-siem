import React from 'react';
import { Cpu } from 'lucide-react';
import type { DsaXRayTelemetry } from '../types/siem';

interface DsaXRayInspectorProps {
  xray?: DsaXRayTelemetry;
}

interface XRayCardData {
  unit: string;
  name: string;
  file: string;
  complexity: string;
  primaryStat: string;
  metrics: { label: string; value: string }[];
  latencyUs: number;
  highlight?: boolean;
}

export const DsaXRayInspector: React.FC<DsaXRayInspectorProps> = ({ xray }) => {
  const cards: XRayCardData[] = [
    {
      unit: 'UNIT III',
      name: 'Circular Queue & Deque',
      file: 'ring_buffer.c',
      complexity: 'O(1)',
      primaryStat: `${xray?.ring_buffer.count ?? 0} / ${xray?.ring_buffer.capacity ?? 128}`,
      metrics: [
        { label: 'Enqueued', value: String(xray?.ring_buffer.total_enqueued ?? 0) },
        { label: 'Overwrites', value: String(xray?.ring_buffer.overwrites ?? 0) },
        { label: 'Deque Max', value: `${xray?.ring_buffer.deque_max ?? 0} fails` },
      ],
      latencyUs: xray?.ring_buffer.last_op_us ?? 0,
    },
    {
      unit: 'UNIT I',
      name: 'Doubly & Circular Lists',
      file: 'linked_list.c',
      complexity: 'O(1)',
      primaryStat: `${xray?.linked_lists.dll_total_nodes ?? 0} nodes`,
      metrics: [
        { label: 'DLL History', value: String(xray?.linked_lists.dll_total_nodes ?? 0) },
        { label: 'CLL Sensors', value: String(xray?.linked_lists.cll_sensors ?? 5) },
        { label: 'Round-Robin', value: `${(xray?.linked_lists.cll_last_us ?? 0).toFixed(2)} µs` },
      ],
      latencyUs: xray?.linked_lists.dll_last_us ?? 0,
    },
    {
      unit: 'UNIT II & IV',
      name: 'Stack & Expression Tree',
      file: 'stack_expr.c',
      complexity: 'O(n)',
      primaryStat: `${xray?.stack_expr.undo_depth ?? 0} / ${xray?.stack_expr.redo_depth ?? 0}`,
      metrics: [
        { label: 'Undo Stack', value: String(xray?.stack_expr.undo_depth ?? 0) },
        { label: 'Redo Stack', value: String(xray?.stack_expr.redo_depth ?? 0) },
        { label: 'AST Parser', value: 'Infix → RPN' },
      ],
      latencyUs: xray?.stack_expr.last_op_us ?? 0,
    },
    {
      unit: 'UNIT V',
      name: 'Double-Hashing Table',
      file: 'hash_table.c',
      complexity: 'O(1) avg',
      primaryStat: `${((xray?.hash_table.load_factor ?? 0) * 100).toFixed(1)}% load`,
      metrics: [
        { label: 'Active IPs', value: `${xray?.hash_table.count ?? 0}/${xray?.hash_table.capacity ?? 131}` },
        { label: 'Collisions', value: String(xray?.hash_table.collisions ?? 0) },
        { label: 'Lookups', value: String(xray?.hash_table.lookups ?? 0) },
      ],
      latencyUs: xray?.hash_table.last_op_us ?? 0,
    },
    {
      unit: 'UNIT V',
      name: 'Malicious Signature Trie',
      file: 'trie.c',
      complexity: 'O(L)',
      primaryStat: `${xray?.trie.hits ?? 0} hits`,
      metrics: [
        { label: 'Trie Nodes', value: String(xray?.trie.nodes ?? 0) },
        { label: 'Patterns', value: String(xray?.trie.patterns ?? 0) },
        { label: 'Last Hit', value: xray?.trie.last_hit || '—' },
      ],
      latencyUs: xray?.trie.last_op_us ?? 0,
    },
    {
      unit: 'UNIT V',
      name: 'Binary Max-Heap (Top-K)',
      file: 'heap.c',
      complexity: 'O(log n)',
      primaryStat: `${xray?.max_heap.size ?? 0} actors`,
      metrics: [
        { label: 'Heap Size', value: `${xray?.max_heap.size ?? 0}/${xray?.max_heap.capacity ?? 128}` },
        { label: 'Heapify Ops', value: String(xray?.max_heap.ops ?? 0) },
        { label: 'Ranking', value: 'Risk Score' },
      ],
      latencyUs: xray?.max_heap.last_op_us ?? 0,
    },
    {
      unit: 'PART B #1',
      name: 'Red-Black Tree Quarantine',
      file: 'rbtree.c',
      complexity: 'O(log n)',
      primaryStat: `${xray?.rbtree.rotations ?? 0} rotations`,
      metrics: [
        { label: 'Nodes (R/B)', value: `${xray?.rbtree.nodes ?? 0} (${xray?.rbtree.red ?? 0}R/${xray?.rbtree.black ?? 0}B)` },
        { label: 'Black-Height', value: String(xray?.rbtree.black_height ?? 0) },
        { label: 'Tree Height', value: String(xray?.rbtree.height ?? 0) },
      ],
      latencyUs: xray?.rbtree.last_op_us ?? 0,
      highlight: true,
    },
    {
      unit: 'PART B #2',
      name: 'Segment Tree (60s)',
      file: 'segtree.c',
      complexity: 'O(log W)',
      primaryStat: `${xray?.segtree.queries ?? 0} queries`,
      metrics: [
        { label: 'Buckets', value: `${xray?.segtree.window ?? 60} sec` },
        { label: 'Tree Nodes', value: '240' },
        { label: 'Aggregates', value: 'Sum + Max' },
      ],
      latencyUs: xray?.segtree.last_op_us ?? 0,
      highlight: true,
    },
    {
      unit: 'PART B #3',
      name: 'Probabilistic Skip List',
      file: 'skiplist.c',
      complexity: 'O(log n)',
      primaryStat: `${xray?.skiplist.nodes ?? 0} alerts`,
      metrics: [
        { label: 'Active Levels', value: `${xray?.skiplist.levels ?? 1} / ${xray?.skiplist.max_levels ?? 8}` },
        { label: 'Comparisons', value: String(xray?.skiplist.comparisons ?? 0) },
        { label: 'Index Key', value: 'Timestamp' },
      ],
      latencyUs: xray?.skiplist.last_op_us ?? 0,
      highlight: true,
    },
    {
      unit: 'PART B #4',
      name: 'Attack Graph & Tarjan SCC',
      file: 'graph.c',
      complexity: 'O(V + E)',
      primaryStat: `${xray?.graph.botnet_rings ?? 0} bot rings`,
      metrics: [
        { label: 'Vertices / Edges', value: `${xray?.graph.vertices ?? 0}V / ${xray?.graph.edges ?? 0}E` },
        { label: 'SCC Clusters', value: String(xray?.graph.scc_count ?? 0) },
        { label: 'BFS / DFS', value: `${xray?.graph.bfs_reachable ?? 0} / d=${xray?.graph.dfs_depth ?? 0}` },
      ],
      latencyUs: xray?.graph.last_op_us ?? 0,
      highlight: (xray?.graph.botnet_rings ?? 0) > 0,
    },
  ];

  return (
    <section id="xray" className="reveal-section mx-auto max-w-[1440px] px-6 py-20 lg:px-12">
      <div className="gold-hairline mb-16" />

      <div className="mb-12 flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div>
          <div className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.24em] text-[#C8A96A]">
            <Cpu className="h-3.5 w-3.5" />
            Live C Memory Telemetry · Units I–V + Part B
          </div>
          <h2 className="mt-2 font-serif text-4xl font-medium text-[#F5F2EB] sm:text-5xl">
            DSA X-Ray Inspector
          </h2>
        </div>
        <p className="max-w-md text-sm text-[#8FA39B]">
          Every structural invariant — rotations, collisions, black-height, Skip List levels, and
          microsecond timing — streamed directly from C11 heap memory.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        {cards.map((card) => (
          <div
            key={card.file}
            className={`chronos-card chronos-card-hover flex flex-col justify-between rounded-2xl p-5 ${
              card.highlight ? 'border-[#C8A96A]/35' : ''
            }`}
          >
            <div>
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#C8A96A]">
                  {card.unit}
                </span>
                <span className="rounded-full border border-[#C8A96A]/30 bg-[#060D0B] px-2 py-0.5 font-mono text-[10px] text-[#DFC48D]">
                  {card.complexity}
                </span>
              </div>

              <h3 className="mt-3 font-serif text-xl font-medium text-[#F5F2EB]">{card.name}</h3>
              <div className="mt-0.5 font-mono text-[11px] text-[#8FA39B]">{card.file}</div>

              <div className="mt-4 font-mono text-2xl font-semibold text-[#F5F2EB]">
                {card.primaryStat}
              </div>
            </div>

            <div className="mt-5 space-y-2 border-t border-[#C8A96A]/15 pt-4 font-mono text-[11px]">
              {card.metrics.map((m) => (
                <div key={m.label} className="flex items-center justify-between gap-2">
                  <span className="text-[#8FA39B]">{m.label}</span>
                  <span className="truncate text-right text-[#F5F2EB]">{m.value}</span>
                </div>
              ))}
              <div className="flex items-center justify-between pt-1 text-[10px] text-[#C8A96A]">
                <span>Last Op Latency</span>
                <span>{card.latencyUs.toFixed(2)} µs</span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
};
