import { useEffect, useRef, useState } from 'react';
import Lenis from 'lenis';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { useSiemStream } from './hooks/useSiemStream';
import { Navbar } from './components/Navbar';
import { HeroSection } from './components/HeroSection';
import { LiveLogAndSegTree } from './components/LiveLogAndSegTree';
import { DsaXRayInspector } from './components/DsaXRayInspector';
import { QuarantineAndRuleLab } from './components/QuarantineAndRuleLab';
import { AttackGraph3D } from './components/AttackGraph3D';

gsap.registerPlugin(ScrollTrigger);

export function App() {
  const {
    state,
    connected,
    error,
    simulating,
    simulate,
    queryRange,
    evalRule,
    blockIp,
    unblockIp,
    undo,
    redo,
  } = useSiemStream();

  const [scrollProgress, setScrollProgress] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const lenis = new Lenis({
      duration: 1.15,
      easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
      smoothWheel: true,
    });

    lenis.on('scroll', (e: { progress: number }) => {
      ScrollTrigger.update();
      setScrollProgress(e.progress || 0);
    });

    const raf = (time: number) => {
      lenis.raf(time * 1000);
    };
    gsap.ticker.add(raf);
    gsap.ticker.lagSmoothing(0);

    const ctx = gsap.context(() => {
      gsap.from('.hero-stagger > *', {
        y: 26,
        opacity: 0,
        duration: 0.9,
        stagger: 0.1,
        ease: 'power3.out',
      });

      gsap.utils.toArray<HTMLElement>('.reveal-section').forEach((sec) => {
        gsap.from(sec, {
          y: 36,
          opacity: 0,
          duration: 0.85,
          ease: 'power3.out',
          scrollTrigger: {
            trigger: sec,
            start: 'top 84%',
            once: true,
          },
        });
      });
    }, rootRef);

    return () => {
      ctx.revert();
      gsap.ticker.remove(raf);
      lenis.destroy();
    };
  }, []);

  return (
    <div ref={rootRef} className="min-h-screen bg-[#060D0B] text-[#F5F2EB]">
      <Navbar
        connected={connected}
        activeMode={state?.active_mode ?? 'normal'}
        pipelineUs={state?.kpis.pipeline_us}
      />

      {error && (
        <div className="fixed bottom-5 right-5 z-50 rounded-full border border-[#D94B4B]/50 bg-[#060D0B]/95 px-4 py-2 font-mono text-xs text-[#D94B4B] shadow-2xl backdrop-blur-md">
          {error}
        </div>
      )}

      <main>
        <HeroSection
          state={state}
          simulating={simulating}
          scrollProgress={scrollProgress}
          onSimulate={simulate}
        />

        <LiveLogAndSegTree state={state} onQueryRange={queryRange} />

        <DsaXRayInspector xray={state?.dsa_xray} />

        <QuarantineAndRuleLab
          state={state}
          onBlockIp={blockIp}
          onUnblockIp={unblockIp}
          onUndo={undo}
          onRedo={redo}
          onEvalRule={evalRule}
        />

        <AttackGraph3D state={state} onSimulateBotnet={() => simulate('botnet_ring')} />
      </main>

      <footer className="border-t border-[#C8A96A]/15 bg-[#060D0B] py-10">
        <div className="mx-auto flex max-w-[1440px] flex-col items-center justify-between gap-4 px-6 font-mono text-xs text-[#8FA39B] sm:flex-row lg:px-12">
          <div>
            <span className="text-[#C8A96A]">CHRONOS SIEM</span> · CS233AI Data Structures &amp;
            Applications Experiential Learning Prototype
          </div>
          <div>Pure C11 Embedded HTTP/SSE Engine · React + Three.js + GSAP + Lenis</div>
        </div>
      </footer>
    </div>
  );
}

export default App;
