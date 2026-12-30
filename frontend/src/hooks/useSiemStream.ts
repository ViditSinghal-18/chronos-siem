import { useCallback, useEffect, useRef, useState } from 'react';
import type { RangeQueryResponse, RuleEvalResponse, SiemState } from '../types/siem';

const isLocalPreview =
  typeof window !== 'undefined' &&
  (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') &&
  window.location.port === '4173';

const API_BASE =
  import.meta.env.VITE_API_BASE || (isLocalPreview ? 'http://localhost:8080' : '');

export function useSiemStream() {
  const [state, setState] = useState<SiemState | null>(null);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [simulating, setSimulating] = useState(false);
  const eventSourceRef = useRef<EventSource | null>(null);

  const fetchSnapshot = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/state`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as SiemState;
      setState(data);
      setConnected(true);
      setError(null);
    } catch {
      setConnected(false);
      setError('C Engine offline — start backend on port 8080');
    }
  }, []);

  useEffect(() => {
    fetchSnapshot();

    const sseUrl = `${API_BASE}/api/stream`;
    let es: EventSource | null = null;
    let pollTimer: number | null = null;

    const connectSse = () => {
      try {
        es = new EventSource(sseUrl);
        eventSourceRef.current = es;

        es.addEventListener('state', (evt) => {
          try {
            const parsed = JSON.parse((evt as MessageEvent).data) as SiemState;
            setState(parsed);
            setConnected(true);
            setError(null);
          } catch {
            // ignore malformed frame
          }
        });

        es.onopen = () => {
          setConnected(true);
          setError(null);
        };

        es.onerror = () => {
          setConnected(false);
        };
      } catch {
        pollTimer = window.setInterval(fetchSnapshot, 900);
      }
    };

    connectSse();

    return () => {
      if (es) es.close();
      if (pollTimer !== null) window.clearInterval(pollTimer);
    };
  }, [fetchSnapshot]);

  const simulate = useCallback(
    async (mode: 'normal' | 'ssh_bruteforce' | 'credential_stuffing' | 'botnet_ring' | 'burst' | 'reset') => {
      setSimulating(true);
      try {
        await fetch(`${API_BASE}/api/simulate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode }),
        });
        await fetchSnapshot();
      } finally {
        setSimulating(false);
      }
    },
    [fetchSnapshot]
  );

  const queryRange = useCallback(async (start: number, end: number): Promise<RangeQueryResponse> => {
    const res = await fetch(`${API_BASE}/api/query/range`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ start, end }),
    });
    return (await res.json()) as RangeQueryResponse;
  }, []);

  const evalRule = useCallback(async (expr: string): Promise<RuleEvalResponse> => {
    const res = await fetch(`${API_BASE}/api/rule/eval`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ expr }),
    });
    return (await res.json()) as RuleEvalResponse;
  }, []);

  const blockIp = useCallback(
    async (ip: string, reason = 'Analyst manual quarantine') => {
      await fetch(`${API_BASE}/api/block`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, reason }),
      });
      await fetchSnapshot();
    },
    [fetchSnapshot]
  );

  const unblockIp = useCallback(
    async (ip: string) => {
      await fetch(`${API_BASE}/api/unblock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      await fetchSnapshot();
    },
    [fetchSnapshot]
  );

  const undo = useCallback(async () => {
    const res = await fetch(`${API_BASE}/api/undo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    const data = await res.json();
    await fetchSnapshot();
    return data;
  }, [fetchSnapshot]);

  const redo = useCallback(async () => {
    const res = await fetch(`${API_BASE}/api/redo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    const data = await res.json();
    await fetchSnapshot();
    return data;
  }, [fetchSnapshot]);

  return {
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
    refresh: fetchSnapshot,
  };
}
