import React, { useMemo, useRef } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import { OrbitControls, Line, Html } from '@react-three/drei';
import * as THREE from 'three';
import { Network } from 'lucide-react';
import type { GraphEdge, GraphNode, SiemState } from '../types/siem';

interface GraphSceneProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const GraphTopologyScene: React.FC<GraphSceneProps> = ({ nodes, edges }) => {
  const pulseRef = useRef<THREE.Group>(null);

  const positions = useMemo(() => {
    const map = new Map<string, [number, number, number]>();
    const hosts = nodes.filter((n) => n.type === 'HOST');
    const bots = nodes.filter((n) => n.type === 'BOT_NODE' || n.in_cycle);
    const attackers = nodes.filter((n) => n.type === 'ATTACKER' && !n.in_cycle);

    hosts.forEach((n, i) => {
      const a = (i / Math.max(1, hosts.length)) * Math.PI * 2;
      map.set(n.id, [Math.cos(a) * 1.4, 0.9, Math.sin(a) * 1.4]);
    });

    bots.forEach((n, i) => {
      const a = (i / Math.max(1, bots.length)) * Math.PI * 2 + 0.5;
      map.set(n.id, [Math.cos(a) * 2.35, -0.5 + (i % 2) * 0.45, Math.sin(a) * 2.35]);
    });

    attackers.forEach((n, i) => {
      const a = (i / Math.max(1, attackers.length)) * Math.PI * 2;
      map.set(n.id, [Math.cos(a) * 3.4, -1.1 + (i % 3) * 0.65, Math.sin(a) * 3.4]);
    });

    return map;
  }, [nodes]);

  useFrame((_, delta) => {
    if (pulseRef.current) {
      pulseRef.current.rotation.y += delta * 0.06;
    }
  });

  return (
    <group ref={pulseRef}>
      {/* Directed Edges */}
      {edges.map((edge, idx) => {
        const p1 = positions.get(edge.source);
        const p2 = positions.get(edge.target);
        if (!p1 || !p2) return null;
        const isHot = edge.lateral;
        return (
          <Line
            key={`${edge.source}-${edge.target}-${idx}`}
            points={[p1, p2]}
            color={isHot ? '#D94B4B' : '#C8A96A'}
            lineWidth={isHot ? 2.4 : 1.1}
            transparent
            opacity={isHot ? 0.92 : 0.4}
          />
        );
      })}

      {/* Graph Vertices */}
      {nodes.map((node) => {
        const pos = positions.get(node.id);
        if (!pos) return null;
        const isCycle = node.in_cycle || node.type === 'BOT_NODE';
        const isHost = node.type === 'HOST';
        const color = isCycle ? '#D94B4B' : isHost ? '#F5F2EB' : '#C8A96A';
        const radius = isHost ? 0.22 : isCycle ? 0.2 : 0.14;

        return (
          <group key={node.id} position={pos}>
            <mesh>
              <sphereGeometry args={[radius, 24, 24]} />
              <meshStandardMaterial
                color={color}
                emissive={color}
                emissiveIntensity={isCycle ? 0.95 : 0.35}
                metalness={0.65}
                roughness={0.25}
              />
            </mesh>
            {isCycle && (
              <mesh rotation={[Math.PI / 2, 0, 0]}>
                <ringGeometry args={[0.28, 0.33, 32]} />
                <meshBasicMaterial color="#D94B4B" side={THREE.DoubleSide} transparent opacity={0.75} />
              </mesh>
            )}
            <Html distanceFactor={9} center style={{ pointerEvents: 'none' }}>
              <div
                className={`whitespace-nowrap rounded-md border px-1.5 py-0.5 font-mono text-[9px] backdrop-blur-md ${
                  isCycle
                    ? 'border-[#D94B4B]/60 bg-[#060D0B]/85 text-[#F5F2EB]'
                    : 'border-[#C8A96A]/35 bg-[#060D0B]/75 text-[#8FA39B]'
                }`}
              >
                {node.id}
                {isCycle ? ` [SCC#${node.scc_id}]` : ''}
              </div>
            </Html>
          </group>
        );
      })}
    </group>
  );
};

interface AttackGraph3DProps {
  state: SiemState | null;
  onSimulateBotnet: () => void;
}

export const AttackGraph3D: React.FC<AttackGraph3DProps> = ({ state, onSimulateBotnet }) => {
  const nodes = state?.graph.nodes ?? [];
  const edges = state?.graph.edges ?? [];
  const graphStats = state?.dsa_xray.graph;
  const cyclicNodes = nodes.filter((n) => n.in_cycle);

  return (
    <section id="topology" className="reveal-section mx-auto max-w-[1440px] px-6 py-20 lg:px-12">
      <div className="gold-hairline mb-16" />

      <div className="mb-10 flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div>
          <div className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.24em] text-[#C8A96A]">
            <Network className="h-3.5 w-3.5" />
            Unit V + Part B #4 · Directed Adjacency List &amp; Tarjan SCC
          </div>
          <h2 className="mt-2 font-serif text-4xl font-medium text-[#F5F2EB] sm:text-5xl">
            3D Attack Graph &amp; Botnet SCC Topology
          </h2>
        </div>
        <button
          type="button"
          onClick={onSimulateBotnet}
          className="self-start rounded-full border border-[#D94B4B]/50 bg-[#D94B4B]/12 px-5 py-2.5 font-mono text-xs uppercase tracking-[0.14em] text-[#F5F2EB] transition-colors hover:bg-[#D94B4B]/25 md:self-auto"
        >
          Trigger Botnet Ring (Tarjan SCC)
        </button>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="chronos-card relative h-[520px] overflow-hidden rounded-3xl lg:col-span-8">
          <Canvas camera={{ position: [0, 2.8, 7.2], fov: 46 }} dpr={[1, 2]}>
            <ambientLight intensity={0.55} />
            <pointLight position={[6, 6, 6]} intensity={1.6} color="#DFC48D" />
            <pointLight position={[-6, -4, -4]} intensity={1.0} color="#D94B4B" />
            <gridHelper args={[14, 18, '#234034', '#0e1f18']} position={[0, -1.8, 0]} />
            <GraphTopologyScene nodes={nodes} edges={edges} />
            <OrbitControls enablePan={false} minDistance={3.5} maxDistance={12} />
          </Canvas>

          <div className="pointer-events-none absolute top-5 left-5 flex flex-wrap gap-3 font-mono text-[10px]">
            <span className="rounded-full border border-[#F5F2EB]/30 bg-[#060D0B]/80 px-3 py-1 text-[#F5F2EB]">
              ● Target Hosts
            </span>
            <span className="rounded-full border border-[#C8A96A]/40 bg-[#060D0B]/80 px-3 py-1 text-[#C8A96A]">
              ● Attackers
            </span>
            <span className="rounded-full border border-[#D94B4B]/50 bg-[#060D0B]/80 px-3 py-1 text-[#D94B4B]">
              ● Tarjan SCC Cycle
            </span>
          </div>

          <div className="pointer-events-none absolute bottom-4 right-5 font-mono text-[10px] text-[#8FA39B]">
            Drag to orbit · Scroll to zoom
          </div>
        </div>

        {/* Tarjan SCC & Graph Traversal Telemetry Panel */}
        <div className="chronos-card flex flex-col justify-between rounded-3xl p-6 lg:col-span-4">
          <div>
            <h3 className="font-serif text-2xl text-[#F5F2EB]">Tarjan SCC Diagnostics</h3>
            <p className="mt-1 text-xs text-[#8FA39B]">
              Strongly Connected Components with |V| ≥ 2 reveal coordinated lateral movement rings.
            </p>

            <div className="mt-6 grid grid-cols-2 gap-3 font-mono">
              <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3.5">
                <div className="text-[10px] uppercase text-[#8FA39B]">Vertices / Edges</div>
                <div className="mt-1 text-xl font-semibold text-[#F5F2EB]">
                  {graphStats?.vertices ?? 0} / {graphStats?.edges ?? 0}
                </div>
              </div>
              <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3.5">
                <div className="text-[10px] uppercase text-[#8FA39B]">Botnet Rings</div>
                <div
                  className={`mt-1 text-xl font-semibold ${
                    (graphStats?.botnet_rings ?? 0) > 0 ? 'text-[#D94B4B]' : 'text-[#C8A96A]'
                  }`}
                >
                  {graphStats?.botnet_rings ?? 0}
                </div>
              </div>
              <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3.5">
                <div className="text-[10px] uppercase text-[#8FA39B]">BFS Reachable</div>
                <div className="mt-1 text-xl font-semibold text-[#F5F2EB]">
                  {graphStats?.bfs_reachable ?? 0}
                </div>
              </div>
              <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3.5">
                <div className="text-[10px] uppercase text-[#8FA39B]">DFS Max Depth</div>
                <div className="mt-1 text-xl font-semibold text-[#F5F2EB]">
                  {graphStats?.dfs_depth ?? 0}
                </div>
              </div>
            </div>

            <div className="mt-6">
              <div className="mb-2 font-mono text-[10px] uppercase tracking-[0.18em] text-[#8FA39B]">
                Detected Cyclic Cluster Nodes
              </div>
              {cyclicNodes.length === 0 ? (
                <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/60 p-4 font-mono text-xs text-[#8FA39B]">
                  No lateral movement cycles active. Click &ldquo;Botnet Ring (SCC)&rdquo; to inject
                  a coordinated C2 cycle.
                </div>
              ) : (
                <div className="max-h-48 space-y-2 overflow-y-auto pr-1 font-mono text-xs">
                  {cyclicNodes.map((n) => (
                    <div
                      key={n.id}
                      className="flex items-center justify-between rounded-xl border border-[#D94B4B]/40 bg-[#D94B4B]/10 px-3 py-2"
                    >
                      <span className="font-semibold text-[#F5F2EB]">{n.id}</span>
                      <span className="text-[#D94B4B]">
                        SCC #{n.scc_id} · risk {n.risk}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="mt-4 border-t border-[#C8A96A]/15 pt-3 font-mono text-[11px] text-[#C8A96A]">
            Tarjan + Graph Adjacency Latency: {(graphStats?.last_op_us ?? 0).toFixed(2)} µs
          </div>
        </div>
      </div>
    </section>
  );
};
