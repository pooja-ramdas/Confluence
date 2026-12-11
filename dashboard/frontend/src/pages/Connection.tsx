import { useEffect, useState } from 'react';
import { ApiError, api, endpoints, getApiBase, setApiBase, setBearerToken } from '../api/client';
import { ErrorBlock, PageTitle, Panel, State } from '../components/Shared';

export default function Connection({authorized, onAuthorized, onBaseChange}: {authorized: boolean; onAuthorized: (value: boolean) => void; onBaseChange: (value: string) => void}) {
  const [base, setBase] = useState(getApiBase());
  const [token, setToken] = useState('');
  const [status, setStatus] = useState<'idle' | 'testing' | 'good' | 'bad'>('idle');
  const [health, setHealth] = useState<{status: string; timestamp_utc: string} | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { setBase(getApiBase()); }, []);
  const saveBase = () => {
    try { const parsed = new URL(base); if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('API origin must use HTTP or HTTPS.'); setApiBase(parsed.origin); setBase(parsed.origin); onBaseChange(parsed.origin); setError(''); return true; }
    catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); return false; }
  };
  const check = async () => {
    if (!saveBase()) return;
    setStatus('testing'); setError('');
    try { const result = await endpoints.health(); const ready = await endpoints.ready(); setHealth({...result, status: `${result.status} / ${ready.database}`}); setStatus('good'); }
    catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); setStatus('bad'); }
  };
  const authorize = async () => {
    if (!saveBase()) return;
    setError(''); setBearerToken(token);
    try { await api('/api/v3/security/findings?limit=1'); onAuthorized(true); setToken(''); setStatus('good'); }
    catch (reason) { setBearerToken(''); onAuthorized(false); setStatus('bad'); setError(reason instanceof ApiError && reason.status === 401 ? 'The backend rejected this token. It has been discarded.' : reason instanceof Error ? reason.message : String(reason)); }
  };
  const disconnect = () => { setBearerToken(''); onAuthorized(false); setToken(''); setStatus('idle'); setError(''); };

  return <><PageTitle index="07" kicker="PLATFORM / API & ACCESS" title="Connection settings" intro="Configure a backend origin and keep privileged API access in memory for this browser tab only." />
    {error && <ErrorBlock message={error} />}
    <div className="settings-grid"><Panel title="Backend connection" meta="FASTAPI / VERSIONED REST"><label className="field"><span className="micro">API ORIGIN</span><input value={base} onChange={event => setBase(event.target.value)} placeholder="http://localhost:8000" inputMode="url" /></label><div className="form-actions"><button className="button button--primary" onClick={() => void check()} disabled={status === 'testing'}>{status === 'testing' ? 'Checking…' : 'Check health and readiness'}</button><button className="button button--quiet" onClick={saveBase}>Save origin</button>{status === 'good' && <State kind="good">CONNECTED</State>}{status === 'bad' && <State kind="bad">CHECK FAILED</State>}</div>{health && <div className="condition-list"><div><span>Health response</span><strong>{health.status}</strong></div><div><span>Observed at</span><strong>{health.timestamp_utc}</strong></div></div>}<p className="fine-print">The origin is saved in local browser storage. Do not use a public URL with an untrusted certificate.</p></Panel>
      <Panel title="Privileged API access" meta="SESSION MEMORY ONLY"><div className="auth-state"><span className="micro">CURRENT SESSION</span><State kind={authorized ? 'good' : 'neutral'}>{authorized ? 'AUTHORIZED' : 'PUBLIC READ ONLY'}</State></div>{authorized ? <><p>The operator token is held in JavaScript memory only. Reloading the page clears it.</p><button className="button button--quiet" onClick={disconnect}>Clear token and disconnect</button></> : <><label className="field"><span className="micro">ADMIN TOKEN</span><input type="password" value={token} onChange={event => setToken(event.target.value)} autoComplete="off" placeholder="Paste operator admin token" /></label><button className="button button--primary" onClick={() => void authorize()} disabled={!token.trim()}>Verify and connect</button><p className="fine-print">The operator token is sent only to the configured API origin. It is held in memory and never stored in local storage, URL parameters or the frontend bundle. It must be the separate backend <code>ADMIN_AUTH_TOKEN</code>; telemetry collectors use <code>API_AUTH_TOKEN</code> and cannot access SecureOps evidence or actions.</p></>}</Panel></div>
    <Panel title="Collector ingestion" meta="SERVER SIDE AUTHORIZATION"><p>CallTrace-C and NetWatch ingestion use the same bearer token through the backend APIs. Store it in the collector's protected runtime environment. This page never reveals or generates ingestion credentials.</p><div className="endpoint-list"><code>POST /api/v1/traces/ingest</code><code>POST /api/v2/metrics/ingest</code><code>POST /api/v2/sessions/register</code></div><a className="text-link" href={`${base}/api/docs`} target="_blank" rel="noreferrer">Review FastAPI OpenAPI ↗</a></Panel>
  </>;
}
