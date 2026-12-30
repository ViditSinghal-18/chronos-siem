import React, { useEffect, useState } from 'react';
import { ShieldBan, Undo2, Redo2, Trophy, Search, GitBranch, Play } from 'lucide-react';
import type { RuleEvalResponse, SiemState } from '../types/siem';

interface QuarantineAndRuleLabProps {
  state: SiemState | null;
  onBlockIp: (ip: string, reason?: string) => Promise<void>;
  onUnblockIp: (ip: string) => Promise<void>;
  onUndo: () => Promise<unknown>;
  onRedo: () => Promise<unknown>;
  onEvalRule: (expr: string) => Promise<RuleEvalResponse>;
}

const PRESET_RULES = [
  '(fails > 2 & risk >= 40)',
  '(fails > 5 & risk >= 70)',
  '(hits > 0 | risk >= 80)',
  '(total >= 4 & blocked == 0)',
];

export const QuarantineAndRuleLab: React.FC<QuarantineAndRuleLabProps> = ({
  state,
  onBlockIp,
  onUnblockIp,
  onUndo,
  onRedo,
  onEvalRule,
}) => {
  const [ipInput, setIpInput] = useState('');
  const [reasonInput, setReasonInput] = useState('Brute-force containment');
  const [ruleExpr, setRuleExpr] = useState(PRESET_RULES[0]);
  const [ruleResult, setRuleResult] = useState<RuleEvalResponse | null>(null);
  const [alertSearch, setAlertSearch] = useState('');

  const runRule = async (exprToRun: string) => {
    try {
      const res = await onEvalRule(exprToRun);
      setRuleResult(res);
    } catch {
      // ignore offline error
    }
  };

  useEffect(() => {
    runRule(ruleExpr);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state?.kpis.total_events, state?.kpis.blocked_ips]);

  const handleBlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = ipInput.trim();
    if (!trimmed) return;
    await onBlockIp(trimmed, reasonInput.trim() || 'Manual quarantine');
    setIpInput('');
  };

  const filteredAlerts = (state?.alerts ?? []).filter((a) => {
    if (!alertSearch.trim()) return true;
    const q = alertSearch.toLowerCase();
    return (
      a.src_ip.toLowerCase().includes(q) ||
      a.rule.toLowerCase().includes(q) ||
      a.summary.toLowerCase().includes(q)
    );
  });

  return (
    <section id="quarantine" className="reveal-section mx-auto max-w-[1440px] px-6 py-20 lg:px-12">
      <div className="gold-hairline mb-16" />

      <div className="mb-12">
        <div className="font-mono text-[11px] uppercase tracking-[0.24em] text-[#C8A96A]">
          Red-Black Tree · Max-Heap · Skip List · Expression AST
        </div>
        <h2 className="mt-2 font-serif text-4xl font-medium text-[#F5F2EB] sm:text-5xl">
          Quarantine Registry &amp; Rule Lab
        </h2>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* 1. Red-Black Tree Quarantine + Undo/Redo Stack */}
        <div className="chronos-card rounded-3xl p-6 lg:col-span-6">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-[#C8A96A]/15 pb-4">
            <div className="flex items-center gap-2.5">
              <ShieldBan className="h-4 w-4 text-[#C8A96A]" />
              <h3 className="font-serif text-2xl text-[#F5F2EB]">Red-Black Tree Blocklist</h3>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onUndo}
                disabled={(state?.dsa_xray.stack_expr.undo_depth ?? 0) === 0}
                className="inline-flex items-center gap-1.5 rounded-full border border-[#C8A96A]/35 bg-[#060D0B] px-3 py-1.5 font-mono text-[11px] text-[#F5F2EB] transition-colors hover:border-[#C8A96A] disabled:opacity-40"
              >
                <Undo2 className="h-3 w-3 text-[#C8A96A]" />
                Undo ({state?.dsa_xray.stack_expr.undo_depth ?? 0})
              </button>
              <button
                type="button"
                onClick={onRedo}
                disabled={(state?.dsa_xray.stack_expr.redo_depth ?? 0) === 0}
                className="inline-flex items-center gap-1.5 rounded-full border border-[#C8A96A]/35 bg-[#060D0B] px-3 py-1.5 font-mono text-[11px] text-[#F5F2EB] transition-colors hover:border-[#C8A96A] disabled:opacity-40"
              >
                <Redo2 className="h-3 w-3 text-[#C8A96A]" />
                Redo ({state?.dsa_xray.stack_expr.redo_depth ?? 0})
              </button>
            </div>
          </div>

          <form onSubmit={handleBlockSubmit} className="mb-4 flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="IPv4 to quarantine (e.g. 203.0.113.44)"
              className="flex-1 rounded-xl border border-[#C8A96A]/25 bg-[#060D0B]/80 px-3.5 py-2 font-mono text-xs text-[#F5F2EB] placeholder-[#8FA39B]/60 focus:border-[#C8A96A] focus:outline-none"
            />
            <input
              type="text"
              value={reasonInput}
              onChange={(e) => setReasonInput(e.target.value)}
              placeholder="Reason"
              className="sm:w-44 rounded-xl border border-[#C8A96A]/25 bg-[#060D0B]/80 px-3.5 py-2 font-mono text-xs text-[#F5F2EB] placeholder-[#8FA39B]/60 focus:border-[#C8A96A] focus:outline-none"
            />
            <button
              type="submit"
              className="rounded-xl border border-[#C8A96A]/50 bg-[#C8A96A]/15 px-4 py-2 font-mono text-xs uppercase tracking-[0.12em] text-[#F5F2EB] transition-colors hover:bg-[#C8A96A]/25"
            >
              RB Insert
            </button>
          </form>

          <div className="mb-3 flex flex-wrap gap-3 font-mono text-[11px] text-[#8FA39B]">
            <span>Nodes: {state?.dsa_xray.rbtree.nodes ?? 0}</span>
            <span>Black-Height: {state?.dsa_xray.rbtree.black_height ?? 0}</span>
            <span className="text-[#C8A96A]">
              Rotations: {state?.dsa_xray.rbtree.rotations ?? 0}
            </span>
          </div>

          <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
            {(state?.quarantine ?? []).map((node) => (
              <div
                key={node.ip}
                className="flex items-center justify-between gap-3 rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/65 px-3.5 py-2.5 font-mono text-xs"
              >
                <div className="flex items-center gap-3">
                  <span
                    className={`inline-flex h-5 w-14 items-center justify-center rounded text-[10px] font-semibold ${
                      node.color === 'RED'
                        ? 'bg-[#D94B4B]/20 text-[#D94B4B] border border-[#D94B4B]/40'
                        : 'bg-[#F5F2EB]/10 text-[#F5F2EB] border border-[#F5F2EB]/25'
                    }`}
                  >
                    {node.color}
                  </span>
                  <div>
                    <div className="font-semibold text-[#F5F2EB]">{node.ip}</div>
                    <div className="text-[10px] text-[#8FA39B]">
                      {node.reason} · depth {node.depth}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onUnblockIp(node.ip)}
                  className="rounded-lg border border-[#8FA39B]/25 px-2.5 py-1 text-[10px] uppercase tracking-[0.12em] text-[#8FA39B] transition-colors hover:border-[#C8A96A] hover:text-[#F5F2EB]"
                >
                  Release
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* 2. Top-K Max-Heap Threat Actors */}
        <div className="chronos-card rounded-3xl p-6 lg:col-span-6">
          <div className="mb-4 flex items-center justify-between border-b border-[#C8A96A]/15 pb-4">
            <div className="flex items-center gap-2.5">
              <Trophy className="h-4 w-4 text-[#C8A96A]" />
              <h3 className="font-serif text-2xl text-[#F5F2EB]">
                Top-K Max-Heap Threat Actors
              </h3>
            </div>
            <span className="font-mono text-[11px] text-[#8FA39B]">
              {state?.dsa_xray.max_heap.ops ?? 0} heapify ops
            </span>
          </div>

          <div className="max-h-[330px] space-y-2.5 overflow-y-auto pr-1">
            {(state?.top_attackers ?? []).map((actor, idx) => (
              <div
                key={actor.ip}
                className="flex items-center justify-between gap-3 rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/65 px-4 py-3 font-mono text-xs"
              >
                <div className="flex items-center gap-3">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full border border-[#C8A96A]/35 text-[11px] text-[#C8A96A]">
                    {idx + 1}
                  </span>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-[#F5F2EB]">{actor.ip}</span>
                      {actor.blocked && (
                        <span className="rounded bg-[#D94B4B]/20 px-1.5 py-0.5 text-[9px] text-[#D94B4B]">
                          QUARANTINED
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 text-[10px] text-[#8FA39B]">
                      fails: {actor.failed_logins} · trie sigs: {actor.sig_hits}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  <div className="text-right">
                    <div
                      className={`text-sm font-semibold ${
                        actor.risk_score >= 70 ? 'text-[#D94B4B]' : 'text-[#C8A96A]'
                      }`}
                    >
                      {actor.risk_score}
                    </div>
                    <div className="text-[9px] uppercase text-[#8FA39B]">risk</div>
                  </div>
                  {!actor.blocked ? (
                    <button
                      type="button"
                      onClick={() => onBlockIp(actor.ip, 'Top-K Heap escalation')}
                      className="rounded-lg border border-[#D94B4B]/45 bg-[#D94B4B]/12 px-2.5 py-1 text-[10px] uppercase tracking-[0.1em] text-[#F5F2EB] hover:bg-[#D94B4B]/25"
                    >
                      Block
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onUnblockIp(actor.ip)}
                      className="rounded-lg border border-[#8FA39B]/25 px-2.5 py-1 text-[10px] uppercase tracking-[0.1em] text-[#8FA39B] hover:border-[#C8A96A] hover:text-[#F5F2EB]"
                    >
                      Unblock
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 3. Expression Tree Rule Evaluator */}
        <div className="chronos-card rounded-3xl p-6 lg:col-span-7">
          <div className="mb-4 flex items-center justify-between border-b border-[#C8A96A]/15 pb-4">
            <div className="flex items-center gap-2.5">
              <GitBranch className="h-4 w-4 text-[#C8A96A]" />
              <h3 className="font-serif text-2xl text-[#F5F2EB]">
                Expression Tree Rule Lab
              </h3>
            </div>
            <span className="font-mono text-[11px] text-[#C8A96A]">
              Infix → Postfix → AST
            </span>
          </div>

          <div className="mb-3 flex flex-wrap gap-2">
            {PRESET_RULES.map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => {
                  setRuleExpr(preset);
                  runRule(preset);
                }}
                className={`rounded-full border px-3 py-1 font-mono text-[11px] transition-colors ${
                  ruleExpr === preset
                    ? 'border-[#C8A96A] bg-[#C8A96A]/15 text-[#F5F2EB]'
                    : 'border-[#C8A96A]/20 text-[#8FA39B] hover:border-[#C8A96A]/50'
                }`}
              >
                {preset}
              </button>
            ))}
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={ruleExpr}
              onChange={(e) => setRuleExpr(e.target.value)}
              placeholder="(fails > 5 & risk >= 70)"
              className="flex-1 rounded-xl border border-[#C8A96A]/25 bg-[#060D0B]/85 px-4 py-2.5 font-mono text-xs text-[#F5F2EB] focus:border-[#C8A96A] focus:outline-none"
            />
            <button
              type="button"
              onClick={() => runRule(ruleExpr)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#C8A96A]/50 bg-[#C8A96A]/18 px-5 py-2.5 font-mono text-xs uppercase tracking-[0.14em] text-[#F5F2EB] hover:bg-[#C8A96A]/30"
            >
              <Play className="h-3.5 w-3.5 text-[#C8A96A]" />
              Eval
            </button>
          </div>

          {ruleResult && !ruleResult.ok && (
            <div className="mt-3 rounded-xl border border-[#D94B4B]/40 bg-[#D94B4B]/10 px-4 py-2 font-mono text-xs text-[#D94B4B]">
              Parser Error: {ruleResult.error}
            </div>
          )}

          {ruleResult?.ok && (
            <div className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-2 rounded-xl border border-[#C8A96A]/15 bg-[#060D0B]/70 p-3.5 font-mono text-[11px] sm:grid-cols-2">
                <div>
                  <span className="text-[#8FA39B]">Postfix (RPN): </span>
                  <span className="text-[#C8A96A]">{ruleResult.postfix}</span>
                </div>
                <div>
                  <span className="text-[#8FA39B]">Preorder AST: </span>
                  <span className="text-[#F5F2EB]">{ruleResult.preorder}</span>
                </div>
                <div>
                  <span className="text-[#8FA39B]">AST Nodes: </span>
                  <span className="text-[#F5F2EB]">{ruleResult.tree_nodes}</span>
                </div>
                <div>
                  <span className="text-[#8FA39B]">Compile / Eval: </span>
                  <span className="text-[#C8A96A]">
                    {(ruleResult.compile_us ?? 0).toFixed(2)} µs / {(ruleResult.eval_us ?? 0).toFixed(2)} µs
                  </span>
                </div>
              </div>

              <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1 font-mono text-xs">
                {(ruleResult.matches ?? []).length === 0 ? (
                  <div className="py-3 text-center text-[#8FA39B]">
                    0 tracked IPs currently match this rule.
                  </div>
                ) : (
                  (ruleResult.matches ?? []).map((m) => (
                    <div
                      key={m.ip}
                      className="flex items-center justify-between rounded-lg border border-[#C8A96A]/15 bg-[#060D0B]/60 px-3 py-2"
                    >
                      <span className="font-semibold text-[#F5F2EB]">{m.ip}</span>
                      <span className="text-[#8FA39B]">
                        fails={m.fails} · risk={m.risk} · hits={m.hits} · total={m.total}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* 4. Skip List Forensic Alert Index */}
        <div className="chronos-card rounded-3xl p-6 lg:col-span-5">
          <div className="mb-4 flex items-center justify-between border-b border-[#C8A96A]/15 pb-4">
            <div className="flex items-center gap-2.5">
              <Search className="h-4 w-4 text-[#C8A96A]" />
              <h3 className="font-serif text-2xl text-[#F5F2EB]">Skip List Forensic Index</h3>
            </div>
            <span className="font-mono text-[11px] text-[#8FA39B]">
              L{state?.dsa_xray.skiplist.levels ?? 1} · {state?.dsa_xray.skiplist.nodes ?? 0} alerts
            </span>
          </div>

          <input
            type="text"
            value={alertSearch}
            onChange={(e) => setAlertSearch(e.target.value)}
            placeholder="Filter Skip List alerts by IP, rule, or target..."
            className="mb-3 w-full rounded-xl border border-[#C8A96A]/25 bg-[#060D0B]/80 px-3.5 py-2 font-mono text-xs text-[#F5F2EB] placeholder-[#8FA39B]/60 focus:border-[#C8A96A] focus:outline-none"
          />

          <div className="max-h-60 space-y-2 overflow-y-auto pr-1 font-mono text-xs">
            {filteredAlerts.slice(0, 16).map((al) => (
              <div
                key={al.id}
                className="rounded-xl border border-[#D94B4B]/25 bg-[#060D0B]/70 px-3.5 py-2.5"
              >
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-semibold text-[#D94B4B]">{al.rule}</span>
                  <span className="text-[10px] text-[#C8A96A]">risk {al.risk_score}</span>
                </div>
                <div className="mt-1 text-[11px] text-[#F5F2EB]">{al.summary}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
