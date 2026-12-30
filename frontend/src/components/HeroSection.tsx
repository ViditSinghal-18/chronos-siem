import React from 'react';
import { Flame, Network, KeyRound, Zap, RotateCcw, Radio } from 'lucide-react';
import type { SiemState } from '../types/siem';
import { ChronoThreatCore3D } from './ChronoThreatCore3D';

interface HeroSectionProps {
  state: SiemState | null;
  simulating: boolean;
  scrollProgress: number;
  onSimulate: (
    mode: 'normal' | 'ssh_bruteforce' | 'credential_stuffing' | 'botnet_ring' | 'burst' | 'reset'
  ) => void;
}

export const HeroSection: React.FC<HeroSectionProps> = ({
  state,
  simulating,
  scrollProgress,
  onSimulate,
}) => {
  const kpis = state?.kpis;
  const maxVel = kpis?.max_fail_velocity ?? 0;
  const botRings = state?.dsa_xray.graph.botnet_rings ?? 0;
  const anomalyLevel = Math.min(1, maxVel / 12 + (botRings > 0 ? 0.35 : 0));

  return (
    <section
      id="hero"
      className="relative flex min-h-screen flex-col justify-center overflow-hidden pt-24 pb-16"
    >
      {/* Ambient radial emerald glow */}
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_68%_45%,rgba(200,169,106,0.08),transparent_48%)]" />

      <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 items-center gap-10 px-6 lg:grid-cols-12 lg:px-12">
        {/* Left Editorial Command Column */}
        <div className="hero-stagger relative z-10 lg:col-span-7">
          <div className="mb-5 inline-flex items-center gap-2.5 rounded-full border border-[#C8A96A]/30 bg-[#0B1A15]/80 px-4 py-1.5">
            <Radio className="h-3.5 w-3.5 text-[#C8A96A]" />
            <span className="font-mono text-[11px] uppercase tracking-[0.22em] text-[#C8A96A]">
              Real-Time C11 Telemetry · Mode: {state?.active_mode ?? 'normal'}
            </span>
          </div>

          <h1 className="font-serif text-5xl font-medium leading-[1.03] tracking-tight text-[#F5F2EB] sm:text-6xl xl:text-7xl">
            Precision Telemetry.
            <span className="mt-1 block italic gold-gradient-text">Zero Blind Spots.</span>
          </h1>

          <p className="mt-6 max-w-2xl text-base leading-relaxed text-[#8FA39B] sm:text-lg">
            An embedded <span className="font-mono text-[#F5F2EB]">C11</span> streaming SIEM engineered
            around ten handcrafted data structures — correlating brute-force velocity, Trie signature
            probes, Red-Black quarantine trees, and Tarjan botnet cycles in microseconds.
          </p>

          {/* Simulation Triggers */}
          <div className="mt-8">
            <div className="mb-3 font-mono text-[11px] uppercase tracking-[0.2em] text-[#8FA39B]">
              Inject Live Threat Vector into C Pipeline
            </div>
            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                disabled={simulating}
                onClick={() => onSimulate('ssh_bruteforce')}
                className="group inline-flex items-center gap-2 rounded-full border border-[#D94B4B]/50 bg-[#D94B4B]/12 px-5 py-2.5 text-xs font-medium uppercase tracking-[0.14em] text-[#F5F2EB] transition-all duration-300 hover:border-[#D94B4B] hover:bg-[#D94B4B]/25 disabled:opacity-50"
              >
                <Flame className="h-3.5 w-3.5 text-[#D94B4B]" />
                SSH Brute-Force
              </button>

              <button
                type="button"
                disabled={simulating}
                onClick={() => onSimulate('botnet_ring')}
                className="inline-flex items-center gap-2 rounded-full border border-[#C8A96A]/45 bg-[#0B1A15]/90 px-5 py-2.5 text-xs font-medium uppercase tracking-[0.14em] text-[#F5F2EB] transition-all duration-300 hover:border-[#C8A96A] hover:bg-[#C8A96A]/15 disabled:opacity-50"
              >
                <Network className="h-3.5 w-3.5 text-[#C8A96A]" />
                Botnet Ring (SCC)
              </button>

              <button
                type="button"
                disabled={simulating}
                onClick={() => onSimulate('credential_stuffing')}
                className="inline-flex items-center gap-2 rounded-full border border-[#C8A96A]/30 bg-[#0B1A15]/80 px-5 py-2.5 text-xs font-medium uppercase tracking-[0.14em] text-[#F5F2EB] transition-all duration-300 hover:border-[#C8A96A] hover:bg-[#C8A96A]/15 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5 text-[#C8A96A]" />
                Credential Stuffing
              </button>

              <button
                type="button"
                disabled={simulating}
                onClick={() => onSimulate('burst')}
                className="inline-flex items-center gap-2 rounded-full border border-[#C8A96A]/30 bg-[#0B1A15]/80 px-5 py-2.5 text-xs font-medium uppercase tracking-[0.14em] text-[#F5F2EB] transition-all duration-300 hover:border-[#C8A96A] hover:bg-[#C8A96A]/15 disabled:opacity-50"
              >
                <Zap className="h-3.5 w-3.5 text-[#C8A96A]" />
                Burst
              </button>

              <button
                type="button"
                disabled={simulating}
                onClick={() => onSimulate('reset')}
                className="inline-flex items-center gap-2 rounded-full border border-[#8FA39B]/25 bg-transparent px-4 py-2.5 text-xs font-medium uppercase tracking-[0.14em] text-[#8FA39B] transition-all duration-300 hover:border-[#F5F2EB]/40 hover:text-[#F5F2EB] disabled:opacity-50"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset
              </button>
            </div>
          </div>

          {/* Headline KPIs */}
          <div className="mt-10 grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div className="chronos-card rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#8FA39B]">
                Events / sec
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold text-[#F5F2EB]">
                {(kpis?.events_per_sec ?? 0).toFixed(2)}
              </div>
              <div className="mt-1 font-mono text-[11px] text-[#C8A96A]">
                {kpis?.total_events ?? 0} total ingested
              </div>
            </div>

            <div className="chronos-card rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#8FA39B]">
                Active Anomalies
              </div>
              <div
                className={`mt-2 font-mono text-2xl font-semibold ${
                  (kpis?.total_anomalies ?? 0) > 5 ? 'text-[#D94B4B]' : 'text-[#F5F2EB]'
                }`}
              >
                {kpis?.total_anomalies ?? 0}
              </div>
              <div className="mt-1 font-mono text-[11px] text-[#8FA39B]">
                Peak fail vel: {kpis?.max_fail_velocity ?? 0}
              </div>
            </div>

            <div className="chronos-card rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#8FA39B]">
                Blocked IPs (RB)
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold text-[#C8A96A]">
                {kpis?.blocked_ips ?? 0}
              </div>
              <div className="mt-1 font-mono text-[11px] text-[#8FA39B]">
                {kpis?.active_ips ?? 0} tracked sessions
              </div>
            </div>

            <div className="chronos-card rounded-2xl p-4">
              <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#8FA39B]">
                Engine Latency
              </div>
              <div className="mt-2 font-mono text-2xl font-semibold text-[#F5F2EB]">
                {(kpis?.pipeline_us ?? 0).toFixed(1)}
                <span className="ml-1 text-xs font-normal text-[#C8A96A]">µs</span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-[#8FA39B]">10-stage C pipeline</div>
            </div>
          </div>
        </div>

        {/* Right 3D Chrono-Threat Core Stage */}
        <div className="relative h-[420px] w-full sm:h-[500px] lg:col-span-5 lg:h-[580px]">
          <div className="chronos-card relative h-full w-full overflow-hidden rounded-3xl">
            <ChronoThreatCore3D anomalyLevel={anomalyLevel} scrollProgress={scrollProgress} />

            {/* Watch Dial Telemetry Overlay */}
            <div className="pointer-events-none absolute top-5 left-5 right-5 flex items-center justify-between">
              <span className="font-mono text-[10px] uppercase tracking-[0.22em] text-[#C8A96A]">
                Chrono-Threat Tourbillon
              </span>
              <span
                className={`font-mono text-[10px] uppercase tracking-[0.18em] ${
                  anomalyLevel > 0.35 ? 'text-[#D94B4B]' : 'text-[#8FA39B]'
                }`}
              >
                {anomalyLevel > 0.35 ? 'ANOMALY PULSE ACTIVE' : 'NOMINAL CADENCE'}
              </span>
            </div>

            {/* Bottom Circular Linked List Sensor Ring Ticker */}
            <div className="pointer-events-none absolute bottom-4 left-4 right-4 rounded-2xl border border-[#C8A96A]/15 bg-[#060D0B]/80 px-4 py-3 backdrop-blur-md">
              <div className="mb-1.5 flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.18em] text-[#8FA39B]">
                <span>Round-Robin Sensor Ring (CLL)</span>
                <span className="text-[#C8A96A]">{state?.sensors.length ?? 5} Nodes</span>
              </div>
              <div className="flex flex-wrap gap-2">
                {(state?.sensors ?? []).map((s) => (
                  <span
                    key={s.name}
                    className={`rounded-md border px-2 py-0.5 font-mono text-[10px] ${
                      s.active
                        ? 'border-[#C8A96A]/60 bg-[#C8A96A]/15 text-[#F5F2EB]'
                        : 'border-[#8FA39B]/20 text-[#8FA39B]'
                    }`}
                  >
                    {s.name} · {s.events}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
