import React, { useEffect, useState } from 'react';
import { Terminal, SlidersHorizontal, AlertTriangle } from 'lucide-react';
import type { RangeQueryResponse, SiemState } from '../types/siem';

interface LiveLogAndSegTreeProps {
  state: SiemState | null;
  onQueryRange: (start: number, end: number) => Promise<RangeQueryResponse>;
}

export const LiveLogAndSegTree: React.FC<LiveLogAndSegTreeProps> = ({ state, onQueryRange }) => {
  const [startSec, setStartSec] = useState(15);
  const [endSec, setEndSec] = useState(59);
  const [rangeResult, setRangeResult] = useState<RangeQueryResponse | null>(null);

  useEffect(() => {
    let active = true;
    const lo = Math.min(startSec, endSec);
    const hi = Math.max(startSec, endSec);
    onQueryRange(lo, hi)
      .then((res) => {
        if (active) setRangeResult(res);
      })
      .catch(() => {
        // ignore offline polling errors
      });
    return () => {
      active = false;
    };
  }, [startSec, endSec, state?.kpis.total_events, onQueryRange]);

  const buckets = state?.segtree_buckets ?? [];
  const maxBucketTotal = Math.max(4, ...buckets.map((b) => b.total));
  const lo = Math.min(startSec, endSec);
  const hi = Math.max(startSec, endSec);

  return (
    <section id="stream" className="reveal-section mx-auto max-w-[1440px] px-6 py-20 lg:px-12">
      <div className="mb-10 flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div>
          <div className="font-mono text-[11px] uppercase tracking-[0.24em] text-[#C8A96A]">
            Unit III &amp; Part B · Real-Time Stream
          </div>
          <h2 className="mt-2 font-serif text-4xl font-medium text-[#F5F2EB] sm:text-5xl">
            Ring Buffer Feed &amp; Segment Tree Window
          </h2>
        </div>
        <div className="font-mono text-xs text-[#8FA39B]">
          Sliding-Window Deque Peak Velocity:{' '}
          <span className="text-[#C8A96A]">{state?.dsa_xray.ring_buffer.deque_max ?? 0} fails</span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Ring Buffer Live Log Ticker */}
        <div className="chronos-card flex flex-col rounded-3xl p-6 lg:col-span-7">
          <div className="mb-4 flex items-center justify-between border-b border-[#C8A96A]/15 pb-4">
            <div className="flex items-center gap-2.5">
              <Terminal className="h-4 w-4 text-[#C8A96A]" />
              <h3 className="font-serif text-xl text-[#F5F2EB]">
                Circular Queue Ingestion Stream
              </h3>
            </div>
            <span className="rounded-full border border-[#C8A96A]/25 px-3 py-1 font-mono text-[11px] text-[#8FA39B]">
              {state?.dsa_xray.ring_buffer.count ?? 0} / {state?.dsa_xray.ring_buffer.capacity ?? 128} slots
            </span>
          </div>

          <div className="max-h-[390px] space-y-2 overflow-y-auto pr-1 font-mono text-xs">
            {(state?.logs ?? []).slice(0, 20).map((log) => {
              const timeStr = new Date(log.ts).toLocaleTimeString([], {
                hour12: false,
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
              });
              return (
                <div
                  key={log.id}
                  className={`flex flex-col justify-between gap-2 rounded-xl border px-3.5 py-2.5 sm:flex-row sm:items-center ${
                    log.anomaly
                      ? 'border-[#D94B4B]/40 bg-[#D94B4B]/10'
                      : 'border-[#C8A96A]/10 bg-[#060D0B]/60'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-[#8FA39B]">{timeStr}</span>
                    <span className="rounded bg-[#0B1A15] px-1.5 py-0.5 text-[10px] text-[#C8A96A]">
                      {log.sensor}
                    </span>
                    <span className="font-semibold text-[#F5F2EB]">{log.src_ip}</span>
                    <span className="text-[#8FA39B]">→</span>
                    <span className="text-[#F5F2EB]">{log.dst_host}</span>
                    <span className="text-[#8FA39B]">{log.endpoint}</span>
                  </div>

                  <div className="flex items-center gap-2">
                    {log.signature && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-[#D94B4B]/20 px-2 py-0.5 text-[10px] text-[#D94B4B]">
                        <AlertTriangle className="h-2.5 w-2.5" />
                        {log.signature}
                      </span>
                    )}
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                        log.anomaly
                          ? 'bg-[#D94B4B]/20 text-[#D94B4B]'
                          : 'bg-[#3CD070]/15 text-[#3CD070]'
                      }`}
                    >
                      {log.action}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Segment Tree 60s Range Query Analyzer */}
        <div className="chronos-card flex flex-col justify-between rounded-3xl p-6 lg:col-span-5">
          <div>
            <div className="mb-4 flex items-center justify-between border-b border-[#C8A96A]/15 pb-4">
              <div className="flex items-center gap-2.5">
                <SlidersHorizontal className="h-4 w-4 text-[#C8A96A]" />
                <h3 className="font-serif text-xl text-[#F5F2EB]">
                  Segment Tree <span className="font-mono text-xs text-[#C8A96A]">O(log W)</span>
                </h3>
              </div>
              <span className="font-mono text-[11px] text-[#8FA39B]">
                Window [{lo}s, {hi}s]
              </span>
            </div>

            {/* 60-Second Bar Visualization */}
            <div className="mb-6 flex h-36 items-end gap-[2px] rounded-2xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3">
              {buckets.map((b) => {
                const inWindow = b.sec >= lo && b.sec <= hi;
                const hPct = Math.max(6, Math.round((b.total / maxBucketTotal) * 100));
                const hasAnomaly = b.anomalies > 0;
                return (
                  <div
                    key={b.sec}
                    title={`t=${b.sec}s · total=${b.total} · anomalies=${b.anomalies} · max_risk=${b.max_risk}`}
                    className="flex h-full flex-1 flex-col justify-end"
                  >
                    <div
                      style={{ height: `${hPct}%` }}
                      className={`w-full rounded-t-sm transition-all duration-300 ${
                        inWindow
                          ? hasAnomaly
                            ? 'bg-[#D94B4B]'
                            : 'bg-[#C8A96A]'
                          : 'bg-[#8FA39B]/20'
                      }`}
                    />
                  </div>
                );
              })}
            </div>

            {/* Dual Sliders */}
            <div className="space-y-4">
              <div>
                <div className="mb-1.5 flex justify-between font-mono text-[11px] text-[#8FA39B]">
                  <span>START BUCKET (t₁)</span>
                  <span className="text-[#F5F2EB]">{startSec}s</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={59}
                  value={startSec}
                  onChange={(e) => setStartSec(Number(e.target.value))}
                  className="chronos-range w-full"
                />
              </div>

              <div>
                <div className="mb-1.5 flex justify-between font-mono text-[11px] text-[#8FA39B]">
                  <span>END BUCKET (t₂)</span>
                  <span className="text-[#F5F2EB]">{endSec}s</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={59}
                  value={endSec}
                  onChange={(e) => setEndSec(Number(e.target.value))}
                  className="chronos-range w-full"
                />
              </div>
            </div>
          </div>

          {/* Live C Query Output */}
          <div className="mt-6 grid grid-cols-2 gap-3 border-t border-[#C8A96A]/15 pt-5">
            <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3">
              <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-[#8FA39B]">
                Range Sum (Events)
              </div>
              <div className="mt-1 font-mono text-xl font-semibold text-[#F5F2EB]">
                {rangeResult?.total_events ?? 0}
                <span className="ml-2 text-xs text-[#D94B4B]">
                  ({rangeResult?.anomaly_events ?? 0} anom)
                </span>
              </div>
            </div>

            <div className="rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3">
              <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-[#8FA39B]">
                Range Max Risk
              </div>
              <div className="mt-1 font-mono text-xl font-semibold text-[#C8A96A]">
                {rangeResult?.max_risk ?? 0}
                <span className="ml-2 text-xs text-[#8FA39B]">
                  avg {(rangeResult?.avg_risk ?? 0).toFixed(1)}
                </span>
              </div>
            </div>

            <div className="col-span-2 flex items-center justify-between rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 px-3.5 py-2.5 font-mono text-xs">
              <span className="text-[#8FA39B]">
                Segment Nodes Visited: <strong className="text-[#F5F2EB]">{rangeResult?.nodes_visited ?? 0}</strong>
              </span>
              <span className="text-[#C8A96A]">
                C Latency: {(rangeResult?.latency_us ?? 0).toFixed(2)} µs
              </span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
