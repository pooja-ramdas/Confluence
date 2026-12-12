/* eslint react-refresh/only-export-components: off -- shared UI primitives and their API hook are consumed together. */
import { Link, useLocation } from 'react-router-dom';
import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { api } from '../api/client';

export function PageTitle({index, kicker, title, intro, children}: {index: string; kicker: string; title: string; intro: string; children?: ReactNode}) {
  return <header className="page-title"><div><div className="eyebrow"><span className="module-index">{index}</span>{kicker}</div><h1>{title}</h1><p>{intro}</p></div>{children && <div className="page-actions">{children}</div>}</header>;
}

export function Panel({title, meta, children, className = ''}: {title: string; meta?: string; children: ReactNode; className?: string}) {
  return <section className={`panel ${className}`}><div className="panel-heading"><h2>{title}</h2>{meta && <span className="micro">{meta}</span>}</div>{children}</section>;
}

export function Metric({label, value, detail, tone = ''}: {label: string; value: string | number; detail?: string; tone?: string}) {
  return <div className={`metric ${tone}`}><span className="micro">{label}</span><strong className="mono">{value}</strong>{detail && <small>{detail}</small>}</div>;
}

export function State({children, kind = 'neutral'}: {children: ReactNode; kind?: 'good' | 'warn' | 'bad' | 'neutral'}) {
  return <span className={`state state--${kind}`}><i />{children}</span>;
}

export function Empty({title, detail}: {title: string; detail: string}) {
  return <div className="empty"><span className="empty-mark">∅</span><strong>{title}</strong><p>{detail}</p></div>;
}

export function Loading({label = 'Querying backend'}: {label?: string}) { return <div className="loading"><span className="spinner" />{label}…</div>; }
export function ErrorBlock({message, onRetry}: {message: string; onRetry?: () => void}) {
  return <div className="error-block"><strong>Request failed</strong><p>{message}</p>{onRetry && <button className="button button--quiet" onClick={onRetry}>Retry request</button>}</div>;
}
export function time(value?: string | null) { if (!value) return '—'; const date = new Date(value); return Number.isNaN(date.valueOf()) ? value : date.toLocaleString(); }
export function shortId(value: string) { return value.length > 18 ? `${value.slice(0, 8)}…${value.slice(-5)}` : value; }

export const navigation = [
  {to: '/', label: 'Index', code: '00'}, {to: '/overview', label: 'System overview', code: '01'},
  {to: '/calltrace', label: 'CallTrace-C', code: '02'}, {to: '/netwatch', label: 'NetWatch AI', code: '03'},
  {to: '/secureops', label: 'SecureOps Agent', code: '04'}, {to: '/reports', label: 'Reports', code: '05'},
  {to: '/docs', label: 'Documentation', code: '06'}, {to: '/connection', label: 'Connection', code: '07'},
];

export function Shell({children, connected, apiBase}: {children: ReactNode; connected: boolean | null; apiBase: string}) {
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  useEffect(() => setMobileOpen(false), [location.pathname]);
  return <div className="app-shell">
    <header className="topbar"><Link className="brand" to="/" aria-label="Confluence home"><span className="brand-symbol"><img src="/tetrahedron.svg" alt="" /></span><span>CONFLUENCE</span></Link>
      <span className="topbar-subtitle">INTELLIGENT RUNTIME DIAGNOSTICS <b>·</b> NETWORK OBSERVABILITY <b>·</b> DEVSECOPS</span>
      <div className="topbar-right"><span className="micro">API</span><span className={`connection-led ${connected === null ? '' : connected ? 'is-up' : 'is-down'}`} title={connected ? 'Backend connected' : connected === false ? 'Backend unavailable' : 'Checking backend'} /><span className="mono api-host">{hostLabel(apiBase)}</span><button className="mobile-menu" aria-label="Toggle navigation" onClick={() => setMobileOpen(!mobileOpen)}>MENU</button></div>
    </header>
    <aside className={`side-nav ${mobileOpen ? 'side-nav--open' : ''}`} aria-label="Primary navigation">
      <div className="side-label micro">PLATFORM / NAVIGATION</div>
      {navigation.map(item => <Link key={item.to} className={`nav-item ${location.pathname === item.to ? 'nav-item--active' : ''}`} to={item.to}><span className="nav-code mono">{item.code}</span>{item.label}{location.pathname === item.to && <span className="nav-arrow">↗</span>}</Link>)}
      <div className="side-bottom"><span className="micro">BACKEND ORIGIN</span><code>{apiBase}</code><Link to="/connection">Configure connection ↗</Link></div>
    </aside>
    <main id="main-content" className="main-content"><div className="breadcrumb micro">CONFLUENCE / {navigation.find(item => item.to === location.pathname)?.label.toUpperCase() || 'MODULE'}</div>{children}<footer className="footer"><span>CONFLUENCE / ENGINEERING CONSOLE</span><span>READS ARE LIVE API DATA · RECORDED DATA IS LABELED</span></footer></main>
  </div>;
}

function hostLabel(origin: string) { try { return new URL(origin).host || origin; } catch { return 'INVALID API ORIGIN'; } }

export function useApi<T>(load: (signal: AbortSignal) => Promise<T>, deps: unknown[] = [], refreshMs?: number) {
  const [state, setState] = useState<{data?: T; error?: Error; loading: boolean; updated?: number}>({loading: true});
  const [revision, setRevision] = useState(0);
  const retry = () => setRevision(value => value + 1);
  useEffect(() => {
    const controller = new AbortController(); let timer: number | undefined;
    const run = async () => {
      setState(previous => ({...previous, loading: !previous.data, error: undefined}));
      let failure: unknown; let succeeded = false;
      for (let attempt = 0; attempt < 4 && !controller.signal.aborted; attempt++) {
        try { const data = await load(controller.signal); if (!controller.signal.aborted) setState({data, loading: false, updated: Date.now()}); succeeded = true; break; }
        catch (error) {
          failure = error;
          const status = typeof error === 'object' && error !== null && 'status' in error ? Number((error as {status: unknown}).status) : 0;
          if (attempt === 3 || (status !== 0 && status !== 502 && status !== 503 && status !== 504)) break;
          await waitForRetry(750 * (2 ** attempt), controller.signal);
        }
      }
      if (!succeeded && failure !== undefined && !controller.signal.aborted) setState(previous => ({...previous, error: failure instanceof Error ? failure : new Error(String(failure)), loading: false}));
      if (refreshMs && !controller.signal.aborted) timer = window.setTimeout(run, refreshMs);
    };
    void run();
    return () => { controller.abort(); if (timer) window.clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, revision, refreshMs]);
  return {...state, retry};
}

function waitForRetry(delay: number, signal: AbortSignal) {
  return new Promise<void>(resolve => {
    let timer = 0;
    const done = () => { window.clearTimeout(timer); signal.removeEventListener('abort', done); resolve(); };
    timer = window.setTimeout(done, delay);
    signal.addEventListener('abort', done, {once: true});
  });
}

export async function post<T>(path: string, payload?: unknown) { return api<T>(path, {method: 'POST', ...(payload === undefined ? {} : {body: JSON.stringify(payload)})}); }
