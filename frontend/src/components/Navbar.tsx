import React from 'react';
import { Shield, Activity } from 'lucide-react';

interface NavbarProps {
  connected: boolean;
  activeMode: string;
  pipelineUs?: number;
}

export const Navbar: React.FC<NavbarProps> = ({ connected, activeMode, pipelineUs }) => {
  return (
    <header className="fixed top-0 left-0 right-0 z-50 border-b border-[#C8A96A]/15 bg-[#060D0B]/75 backdrop-blur-xl">
      <div className="mx-auto flex max-w-[1440px] items-center justify-between px-6 py-4 lg:px-12">
        <a href="#hero" className="group flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-full border border-[#C8A96A]/45 bg-[#0B1A15] transition-transform duration-500 group-hover:rotate-45">
            <Shield className="h-4 w-4 text-[#C8A96A]" />
          </div>
          <div>
            <div className="font-serif text-xl font-semibold tracking-[0.18em] text-[#F5F2EB]">
              CHRONOS
            </div>
            <div className="font-mono text-[10px] uppercase tracking-[0.26em] text-[#C8A96A]">
              Calibre CS233AI · SIEM
            </div>
          </div>
        </a>

        <nav className="hidden items-center gap-8 text-xs font-medium uppercase tracking-[0.18em] text-[#8FA39B] md:flex">
          <a href="#stream" className="transition-colors hover:text-[#C8A96A]">
            Timeline &amp; SegTree
          </a>
          <a href="#xray" className="transition-colors hover:text-[#C8A96A]">
            DSA X-Ray
          </a>
          <a href="#quarantine" className="transition-colors hover:text-[#C8A96A]">
            Quarantine &amp; Rules
          </a>
          <a href="#topology" className="transition-colors hover:text-[#C8A96A]">
            3D Topology
          </a>
        </nav>

        <div className="flex items-center gap-3">
          {pipelineUs !== undefined && (
            <span className="hidden items-center gap-1.5 rounded-full border border-[#C8A96A]/20 bg-[#0B1A15]/80 px-3 py-1 font-mono text-[11px] text-[#8FA39B] sm:inline-flex">
              <Activity className="h-3 w-3 text-[#C8A96A]" />
              {pipelineUs.toFixed(1)} µs
            </span>
          )}
          <div
            className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 font-mono text-[11px] uppercase tracking-[0.14em] ${
              connected
                ? 'border-[#C8A96A]/40 bg-[#0B1A15]/90 text-[#F5F2EB]'
                : 'border-[#D94B4B]/50 bg-[#D94B4B]/10 text-[#D94B4B]'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                connected
                  ? activeMode !== 'normal'
                    ? 'animate-ping bg-[#D94B4B]'
                    : 'animate-pulse bg-[#3CD070]'
                  : 'bg-[#D94B4B]'
              }`}
            />
            {connected ? 'C Engine: Connected' : 'C Engine: Offline'}
          </div>
        </div>
      </div>
    </header>
  );
};
