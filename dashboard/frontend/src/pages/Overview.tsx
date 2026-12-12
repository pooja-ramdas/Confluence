import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { endpoints } from '../api/client';
import type { Anomaly, NetwatchSession, TraceSession } from '../api/types';
import { Empty, ErrorBlock, Loading, Metric, PageTitle, Panel, State, time, useApi } from '../components/Shared';

export default function Overview() {
  const health = useApi(signal => endpoints.health(signal), [], 15000);
  const ready = useApi(signal => endpoints.ready(signal), [], 15000);
  const provider = useApi(signal => endpoints.aiProvider(signal), [], 30000);
  const traces = useApi(signal => endpoints.traceSessions(signal), [], 15000);
  const network = useApi(signal => endpoints.netwatchSessions(undefined, signal), [], 15000);
  const anomalies = useApi(signal => endpoints.anomalies(undefined, signal), [], 15000);
  const security = useApi(signal => endpoints.securityOverview(signal), [], 30000);
  const sessions = useMemo(() => network.data || [], [network.data]);
  const traceSessions = useMemo(() => traces.data || [], [traces.data]);
  const activeCollectors = sessions.filter(session => session.source_scope === 'LIVE' && session.status === 'ACTIVE').length;
  const activeSessions = sessions.filter(session => session.status === 'ACTIVE').length + traceSessions.filter(session => session.status === 'ACTIVE').length;
  const freshness = useMemo(() => {
    const values = [...traceSessions.map(session => session.end_time_utc || session.start_time_utc), ...sessions.map(session => session.created_at || session.start_time_utc)].filter(Boolean) as string[];
    return values.sort().at(-1);
  }, [sessions, traceSessions]);
  const timeline = useMemo(() => [
    ...(traceSessions.slice(0, 6).map((item: TraceSession) => ({at: item.end_time_utc || item.start_time_utc, label: `CallTrace session ${item.session_id.slice(0, 8)}`, source: item.environment, route: '/calltrace'}))),
    ...(sessions.slice(0, 6).map((item: NetwatchSession) => ({at: item.created_at || item.start_time_utc || '', label: `NetWatch ${item.source_scope.toLowerCase()} session ${item.session_id.slice(0, 8)}`, source: item.host_id, route: '/netwatch'}))),
    ...((anomalies.data?.anomalies || []).slice(0, 5).map((item: Anomaly) => ({at: item.timestamp_utc, label: `${item.severity} ${item.anomaly_type.toLowerCase().replaceAll('_', ' ')}`, source: item.detection_method, route: '/netwatch'}))),
  ].filter(item => item.at).sort((a, b) => b.at.localeCompare(a.at)).slice(0, 10), [traceSessions, sessions, anomalies.data]);
  const errors = [health.error, ready.error, provider.error, traces.error, network.error, anomalies.error, security.error].filter(Boolean);
  const loading = health.loading || ready.loading || provider.loading || traces.loading || network.loading || anomalies.loading || security.loading;
  const retryFailed = () => {
    if (health.error) health.retry(); if (ready.error) ready.retry(); if (provider.error) provider.retry();
    if (traces.error) traces.retry(); if (network.error) network.retry(); if (anomalies.error) anomalies.retry(); if (security.error) security.retry();
  };

  return <><PageTitle index="01" kicker="PLATFORM / SITUATIONAL AWARENESS" title="System overview" intro="A current view of the configured Confluence API. Counts and freshness are derived from stored sessions and findings." />
    {loading && <Loading label="Reading platform state" />}{errors.length > 0 && <ErrorBlock message={[...new Set(errors.map(error => error?.message))].join(' · ')} onRetry={retryFailed} />}
    <div className="metric-grid metric-grid--six"><Metric label="COLLECTORS / LIVE" value={network.data ? activeCollectors : '—'} detail={network.data ? activeCollectors ? 'ACTIVE' : 'NO LIVE COLLECTORS' : 'UNAVAILABLE'} /><Metric label="ACTIVE SESSIONS" value={network.data && traces.data ? activeSessions : '—'} detail="TRACE + NETWATCH" /><Metric label="TRACE EVENTS" value={traces.data ? traceSessions.reduce((sum, item) => sum + item.total_events, 0) : '—'} detail={traces.data ? `${traceSessions.length} recorded sessions` : 'UNAVAILABLE'} /><Metric label="ANOMALIES" value={anomalies.data?.count ?? '—'} detail="Recorded detections" tone="tone-warn" /><Metric label="SECURITY FINDINGS" value={security.data?.total_findings ?? '—'} detail="Aggregate only · evidence protected" tone="tone-critical" /><Metric label="API HEALTH" value={health.data?.status?.toUpperCase() || '—'} detail={ready.data?.database || (ready.error ? 'DATABASE UNAVAILABLE' : 'CHECKING DATABASE')} tone={health.data?.status === 'healthy' ? 'tone-good' : 'tone-warn'} /></div>
    <div className="overview-grid"><Panel title="Integrated event stream" meta={timeline.length ? `${timeline.length} RECENT RECORDS` : 'API DATA'}>{timeline.length ? <div className="event-stream">{timeline.map((item, index) => <Link to={item.route} className="event-row" key={`${item.at}-${index}`}><time>{time(item.at)}</time><span className="event-marker" /><strong>{item.label}</strong><span className="event-source">{item.source}</span></Link>)}</div> : <Empty title="No correlated records" detail="Trace sessions, metric sessions and anomaly records will appear here after the backend receives data." />}</Panel>
      <Panel title="Data condition" meta="READINESS / RECENCY"><div className="condition-list"><div><span>API process</span><State kind={health.data ? 'good' : health.error ? 'bad' : 'neutral'}>{health.data?.status || 'checking'}</State></div><div><span>Database</span><State kind={ready.data ? 'good' : ready.error ? 'bad' : 'neutral'}>{ready.data?.database || 'checking'}</State></div><div><span>Latest stored record</span><strong className="mono">{freshness ? time(freshness) : 'NO SESSION DATA'}</strong></div><div><span>AI adapter</span><strong className="mono">{provider.data ? `${provider.data.provider} / ${provider.data.status}${provider.data.model ? ` / ${provider.data.model}` : ""} / connectivity unchecked` : "UNAVAILABLE"}</strong></div><div><span>Telemetry sources</span><strong className="mono">{[...new Set(sessions.map(session => session.source_scope))].join(' / ') || 'NONE RECORDED'}</strong></div></div><Link className="text-link" to="/connection">Connection settings ↗</Link></Panel>
    </div>
    <div className="section-shortcuts"><Link to="/calltrace">02 / Inspect trace sessions ↗</Link><Link to="/netwatch">03 / Inspect telemetry ↗</Link><Link to="/secureops">04 / Review security posture ↗</Link></div>
  </>;
}
