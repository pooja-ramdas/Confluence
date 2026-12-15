import { useMemo, useState } from 'react';
import { api, authorizedText, download, endpoints } from '../api/client';
import type { AgentRun, NetwatchSession, TraceSession } from '../api/types';
import { Empty, ErrorBlock, Loading, PageTitle, Panel, State, shortId, time, useApi } from '../components/Shared';

type ReportItem = {kind: 'CALLTRACE' | 'NETWATCH' | 'SECUREOPS'; id: string; generated: string; source: string; route: string; downloadPath: (format: string) => string};

export default function Reports({authorized}: {authorized: boolean}) {
  const trace = useApi(signal => endpoints.traceSessions(signal));
  const network = useApi(signal => Promise.all(
    ['LIVE', 'CISCO_REPLAY', 'DEMO'].map(scope => endpoints.netwatchSessions(scope, signal))
  ).then(groups => groups.flat()), [], 15000);
  const runs = useApi(signal => authorized ? endpoints.agentRuns(signal) : Promise.resolve([] as AgentRun[]), [authorized]);
  const [filter, setFilter] = useState('ALL');
  const [preview, setPreview] = useState('');
  const [error, setError] = useState('');
  const items = useMemo(() => [
    ...(trace.data || []).map((item: TraceSession): ReportItem => ({kind: 'CALLTRACE', id: item.session_id, generated: item.end_time_utc || item.start_time_utc, source: `Trace API · ${item.environment}`, route: `/api/v1/reports/${encodeURIComponent(item.session_id)}`, downloadPath: format => `/api/v1/reports/${encodeURIComponent(item.session_id)}/${format}`})),
    ...(network.data || []).map((item: NetwatchSession): ReportItem => ({kind: 'NETWATCH', id: item.session_id, generated: item.created_at || item.start_time_utc || '', source: `${item.source_scope} · ${item.host_id}`, route: `/api/v2/reports/${encodeURIComponent(item.session_id)}`, downloadPath: format => `/api/v2/reports/${encodeURIComponent(item.session_id)}/${format}`})),
    ...(authorized ? runs.data || [] : []).map((item: AgentRun): ReportItem => ({kind: 'SECUREOPS', id: item.run_id, generated: item.completed_at_utc || item.started_at_utc, source: `${item.repository} · ${item.mode}`, route: `/api/v3/agent/runs/${encodeURIComponent(item.run_id)}`, downloadPath: () => '/api/v3/security/report'})),
  ].sort((a,b) => b.generated.localeCompare(a.generated)), [trace.data, network.data, runs.data, authorized]);
  const filtered = items.filter(item => filter === 'ALL' || item.kind === filter);
  const showPreview = async (item: ReportItem) => {
    setError(''); setPreview('');
    try { if (item.kind === 'SECUREOPS') setPreview(await authorizedText(item.downloadPath('md'))); else setPreview(JSON.stringify(await api<Record<string, unknown>>(item.route), null, 2)); }
    catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
  };
  const save = async (item: ReportItem, format: string) => {
    setError('');
    try {
      if (item.kind === 'SECUREOPS') { const content = await authorizedText(item.downloadPath(format)); const url = URL.createObjectURL(new Blob([content], {type: 'text/markdown'})); const a = document.createElement('a'); a.href = url; a.download = `secureops-${item.id}.md`; a.click(); URL.revokeObjectURL(url); }
      else await download(item.downloadPath(format), `${item.kind.toLowerCase()}-${item.id}.${format}`);
    } catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
  };
  const loading = trace.loading || network.loading || (authorized && runs.loading);
  const errors = [trace.error, network.error, authorized ? runs.error : undefined].filter(Boolean);
  return <><PageTitle index="05" kicker="PLATFORM / STORED OUTPUTS" title="Report library" intro="Reports are assembled from existing session and agent-run records. Preview and downloads call the report APIs; no sample reports are invented." />
    <div className="filter-tabs">{['ALL','CALLTRACE','NETWATCH',...(authorized ? ['SECUREOPS'] : [])].map(value => <button key={value} className={filter === value ? 'filter-tab--active' : ''} onClick={() => setFilter(value)}>{value}</button>)}</div>
    {loading && <Loading label="Reading report sources" />}{errors.length > 0 && <ErrorBlock message={errors.map(item => item?.message).join(' · ')} onRetry={() => {trace.retry(); network.retry(); runs.retry();}} />}{error && <div className="inline-error">{error}</div>}
    <div className="report-grid">{filtered.map(item => <article className="report-card" key={`${item.kind}-${item.id}`}><div className="report-meta"><span className="module-index">{item.kind}</span><time>{time(item.generated)}</time></div><h2>{item.kind === 'CALLTRACE' ? 'Runtime trace report' : item.kind === 'NETWATCH' ? 'Telemetry session report' : 'Security audit report'}</h2><code>{shortId(item.id)}</code><p>{item.source}</p><div className="report-card-bottom">{item.kind === 'SECUREOPS' && !authorized ? <State kind="warn">AUTH REQUIRED</State> : <><button className="text-link" onClick={() => void showPreview(item)}>Preview ↗</button>{item.kind === 'SECUREOPS' ? <button onClick={() => void save(item, 'md')}>Markdown ↓</button> : <><button onClick={() => void save(item, 'html')}>HTML ↓</button><button onClick={() => void save(item, 'pdf')}>PDF ↓</button></>}</>}</div></article>)}
      {!loading && !filtered.length && <div className="report-empty"><Empty title="No report records" detail="Reports are listed when trace sessions, NetWatch sessions or (with authorization) SecureOps runs exist in the API." /></div>}</div>
    {preview && <Panel title="Report preview" meta="API RESPONSE"><pre className="report-preview">{preview.slice(0, 30000)}</pre><button className="button button--quiet" onClick={() => setPreview('')}>Close preview</button></Panel>}
    <Panel title="Verified historical demo outputs" meta="SOURCE REPOSITORY / HISTORICAL"><p>Task 2 report: recorded controlled workload run. The harness scripted its metric series; this is historical demo output, not live telemetry.</p><a href="https://github.com/pooja-ramdas/Confluence/blob/main/demo/sample_reports/netwatch_report_demo-live-1796078146.html" target="_blank" rel="noreferrer">Preview recorded NetWatch HTML report ↗</a><p>Task 3 report: actual isolated scanner/agent run and validation notes. Finding evidence and private source paths are excluded from this public record.</p><a href="https://github.com/pooja-ramdas/Confluence/blob/main/docs/SECUREOPS-DEMO.md" target="_blank" rel="noreferrer">Preview verified SecureOps run record ↗</a></Panel>
    {!authorized && <p className="micro report-auth-note">SECUREOPS REPORTS ARE OMITTED UNTIL AUTHENTICATED.</p>}
  </>;
}
