import { useEffect, useMemo, useState } from 'react';
import { api, download, endpoints, hasBearerToken, subscribeLiveMetrics } from '../api/client';
import type { Investigation, MetricSample, NetwatchSession } from '../api/types';
import { Plot } from '../components/Plot';
import { Empty, ErrorBlock, Loading, Metric, PageTitle, Panel, State, time, useApi } from '../components/Shared';

type Scope = 'LIVE' | 'CISCO_REPLAY' | 'DEMO';
const names: Record<Scope, string> = {LIVE: 'Live', CISCO_REPLAY: 'Cisco replay', DEMO: 'Demo'};

export default function Netwatch() {
  const [scope, setScope] = useState<Scope>('DEMO');
  const sessions = useApi(signal => endpoints.netwatchSessions(scope, signal), [scope], scope === 'LIVE' ? 15000 : undefined);
  const [selected, setSelected] = useState('');
  const session: NetwatchSession | undefined = sessions.data?.find(item => item.session_id === selected) || sessions.data?.[0];
  const id = session?.session_id || '';
  const isLive = session?.source_scope === 'LIVE' && session.status === 'ACTIVE';
  const metrics = useApi(signal => id ? endpoints.metrics(id, signal) : Promise.resolve({session_id: '', count: 0, samples: [] as MetricSample[]}), [id, isLive], isLive ? 15000 : undefined);
  const snapshot = useApi(signal => id && scope !== 'DEMO' ? endpoints.snapshot(id, signal) : Promise.resolve({} as Record<string, MetricSample>), [id, scope], isLive ? 15000 : undefined);
  const anomalies = useApi(signal => endpoints.anomalies(id, signal), [id], isLive ? 15000 : undefined);
  const [streaming, setStreaming] = useState(false);
  const [streamData, setStreamData] = useState<MetricSample[]>([]);
  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const storedInvestigation = useApi(signal => id ? endpoints.networkInvestigation(id, signal) : Promise.resolve(null), [id]);
  const [actionMessage, setActionMessage] = useState('');
  const [actionError, setActionError] = useState('');

  useEffect(() => {
    setStreamData([]); setStreaming(false);
    if (!id || !isLive) return;
    return subscribeLiveMetrics(id, setStreamData, setStreaming);
  }, [id, isLive]);
  useEffect(() => { setInvestigation(storedInvestigation.data?.session_id === id ? storedInvestigation.data : null); }, [id, storedInvestigation.data]);

  const samples = useMemo(() => {
    if (!streamData.length) return metrics.data?.samples || [];
    const latest = new Map<string, MetricSample>();
    for (const sample of [...(metrics.data?.samples || []), ...streamData]) latest.set(`${sample.metric_name}:${sample.timestamp_utc}`, sample);
    return [...latest.values()].slice(-1000);
  }, [metrics.data?.samples, streamData]);
  const replayTimes = useMemo(() => [...new Set(samples.map(sample => sample.timestamp_utc))].sort(), [samples]);
  const [replayPosition, setReplayPosition] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  useEffect(() => { setReplayPosition(replayTimes.length || null); setPlaying(false); }, [id, replayTimes.length]);
  useEffect(() => {
    if (!playing || scope !== 'DEMO') return;
    const timer = window.setTimeout(() => setReplayPosition(position => {
      return Math.min((position || 0) + 1, replayTimes.length);
    }), 650);
    return () => window.clearTimeout(timer);
  }, [playing, replayPosition, replayTimes.length, scope]);
  useEffect(() => { if (playing && replayPosition !== null && replayPosition >= replayTimes.length) setPlaying(false); }, [playing, replayPosition, replayTimes.length]);
  const replayCutoff = scope === 'DEMO' && replayPosition !== null && replayTimes.length
    ? replayTimes[Math.min(replayPosition, replayTimes.length) - 1]
    : undefined;
  const visibleSamples = replayCutoff ? samples.filter(sample => sample.timestamp_utc <= replayCutoff) : samples;
  const visibleAnomalies = (anomalies.data?.anomalies || []).filter(item => !replayCutoff || item.timestamp_utc <= replayCutoff);
  const grouped = useMemo(() => {
    const map = new Map<string, MetricSample[]>();
    for (const sample of visibleSamples) map.set(sample.metric_name, [...(map.get(sample.metric_name) || []), sample]);
    return map;
  }, [visibleSamples]);
  const displaySnapshot = useMemo(() => {
    if (scope !== 'DEMO' || replayPosition === null) return snapshot.data || {};
    return Object.fromEntries([...grouped.entries()].map(([name, values]) => [name, values.at(-1)!]));
  }, [scope, replayPosition, grouped, snapshot.data]);
  const chartFor = (category: string, title: string) => {
    const sets = [...grouped.entries()].filter(([name, values]) => values[0]?.metric_category === category || name.toLowerCase().includes(category.toLowerCase()));
    if (!sets.length) return <Empty title={`No ${title.toLowerCase()} samples`} detail="The selected session has no samples in this scope/category." />;
    const data: import('plotly.js').Data[] = sets.slice(0, 4).map(([name, values]) => ({type: 'scatter', mode: 'lines+markers', name, x: values.map(item => item.timestamp_utc), y: values.map(item => item.value), line: {color: chartColor(name)}, marker: {size: 4}, customdata: values.map(item => item.unit), hovertemplate: '%{x}<br>%{y} %{customdata}<extra>%{fullData.name}</extra>'}));
    const markerAnomalies = visibleAnomalies.filter(item => sets.some(([name]) => name === item.metric_name) && item.observed_value != null);
    if (markerAnomalies.length) data.push({type: 'scatter', mode: 'markers', name: 'Anomaly', x: markerAnomalies.map(item => item.timestamp_utc), y: markerAnomalies.map(item => item.observed_value as number), marker: {color: '#bd7063', size: 10, symbol: 'x'}, hovertemplate: '%{x}<br>anomaly %{y}<extra></extra>'} as import('plotly.js').Data);
    return <Plot data={data} layout={{xaxis: {title: {text: 'Timestamp (UTC)'}}, yaxis: {title: {text: 'Recorded value'}}}} />;
  };
  const current = (name: string) => Object.values(displaySnapshot).find(value => value.metric_name === name)?.value;
  const total = (namePart: string) => Object.values(displaySnapshot).find(value => value.metric_name.toLowerCase().includes(namePart))?.value;
  const startReplay = async () => {
    setActionError(''); setActionMessage('');
    try { const result = await api<{session_id: string; scenario: string}>('/api/v2/replay/start?scenario=bgp_clear&speed=10', {method: 'POST'}); setActionMessage(`Replay session ${result.session_id} registered. The source scope is CISCO_REPLAY; telemetry appears only when the replay worker ingests samples.`); sessions.retry(); }
    catch (error) { setActionError(error instanceof Error ? error.message : String(error)); }
  };
  const replayAction = async (action: 'pause' | 'resume') => {
    setActionError(''); setActionMessage('');
    try { await api(`/api/v2/replay/${encodeURIComponent(id)}/${action}`, {method: 'POST'}); setActionMessage(`Replay ${action} request accepted for ${id}.`); sessions.retry(); }
    catch (error) { setActionError(error instanceof Error ? error.message : String(error)); }
  };
  const runRca = async () => { setActionError(''); try { setInvestigation(await endpoints.networkRca(id)); } catch (error) { setActionError(error instanceof Error ? error.message : String(error)); } };
  const report = async (format: 'html' | 'pdf') => { setActionError(''); try { await download(`/api/v2/reports/${encodeURIComponent(id)}/${format}`, `netwatch-${id}.${format}`); } catch (error) { setActionError(error instanceof Error ? error.message : String(error)); } };
  const cpu = current('system.cpu.utilization_pct');
  const memory = total('memory');
  const rx = total('rx'); const tx = total('tx');
  const disk = Object.values(displaySnapshot).filter(value => value.metric_name.toLowerCase().includes('disk')).length;

  return <><PageTitle index="03" kicker="MODULE / SYSTEM & NETWORK TELEMETRY" title="NetWatch AI" intro="Inspect actual stored samples by source scope. Replay controls are authenticated; a new replay registration does not manufacture telemetry." />
    <div className="mode-bar" role="tablist" aria-label="Telemetry source scope">{(['LIVE', 'CISCO_REPLAY', 'DEMO'] as Scope[]).map(value => <button key={value} role="tab" aria-selected={scope === value} className={`mode-tab ${scope === value ? 'mode-tab--active' : ''}`} onClick={() => {if (value !== scope) {setScope(value); setSelected(''); setInvestigation(null);}}}>{names[value]}<span className="micro">{value === 'LIVE' ? 'COLLECTOR' : value === 'CISCO_REPLAY' ? 'HISTORICAL' : 'RECORDED'}</span></button>)}<div className="toolbar-spacer" />{scope === 'CISCO_REPLAY' && hasBearerToken() && <button className="button button--quiet" onClick={() => void startReplay()}>Register Cisco replay ↻</button>}</div>
    {sessions.loading && <Loading label={`Reading ${names[scope].toLowerCase()} sessions`} />}{sessions.error && <ErrorBlock message={sessions.error.message} onRetry={sessions.retry} />}{actionError && <div className="inline-error">{actionError}</div>}{actionMessage && <div className="inline-message">{actionMessage}</div>}
    <div className="toolbar"><label className="field"><span className="micro">COLLECTION SESSION</span><select value={session?.session_id || ''} onChange={event => setSelected(event.target.value)}><option value="">Select session</option>{(sessions.data || []).map(item => <option key={item.session_id} value={item.session_id}>{String(item.config.name || item.session_id)} · {item.status}</option>)}</select></label>{session && <><State kind={session.status === 'ACTIVE' ? 'good' : 'neutral'}>{session.source_scope === 'LIVE' && session.status !== 'ACTIVE' ? 'RECORDED' : session.status}</State><span className="scope-chip">{session.source_scope}</span><span className="mono toolbar-meta">{session.host_id} / {session.environment}</span><div className="toolbar-spacer" />{scope === 'CISCO_REPLAY' && hasBearerToken() && <><button className="button button--quiet" onClick={() => void replayAction('pause')}>Pause</button><button className="button button--quiet" onClick={() => void replayAction('resume')}>Resume</button></>}{id && <><button className="button button--quiet" onClick={() => void report('html')}>HTML report ↓</button><button className="button button--quiet" onClick={() => void report('pdf')}>PDF report ↓</button></>}</>}</div>
    {!sessions.loading && !sessions.error && !session && <div><Empty title={`No ${names[scope].toLowerCase()} sessions`} detail={scope === 'LIVE' ? 'No live collector session is stored. Attach a documented NetWatch collector to begin; recorded telemetry will appear here.' : scope === 'CISCO_REPLAY' ? 'Cisco replay data appears after an authorized replay worker ingests a dataset session. Replay registration alone does not create metrics.' : 'No backend-marked DEMO samples are stored. This view will not substitute fabricated data.'} />{scope === 'DEMO' && <p className="empty-support">Historical Task 2 artifact: <a href="https://github.com/pooja-ramdas/Confluence/blob/main/demo/sample_reports/netwatch_report_demo-live-1796078146.html" target="_blank" rel="noreferrer">controlled workload report ↗</a>. Its telemetry series were scripted by the demo harness and are labeled as a historical demonstration.</p>}{scope === 'CISCO_REPLAY' && <p className="empty-support"><a href="https://github.com/cisco-ie/telemetry" target="_blank" rel="noreferrer">Cisco historical dataset ↗</a>; live replay records appear after the authorized worker ingests them.</p>}</div>}
    {session && <>
      <div className="session-provenance"><span className="micro">SOURCE / {session.source_scope}</span><span>{session.source_scope === 'LIVE' && session.status !== 'ACTIVE' ? 'Completed collector recording; stored timestamps are historical.' : `Stored samples from ${session.host_id}; timestamps reflect the collector or replay payload.`}</span>{isLive && <State kind={streaming ? 'good' : 'warn'}>{streaming ? 'SSE CONNECTED' : 'POLLING FALLBACK'}</State>}{session.source_scope === 'CISCO_REPLAY' && <a href="https://github.com/cisco-ie/telemetry" target="_blank" rel="noreferrer">Cisco telemetry provenance ↗</a>}</div>
      {scope === 'DEMO' && replayTimes.length > 1 && <div className="demo-replay"><span><strong>{session.config.recording_origin ? 'Measured collector replay' : 'Recorded Task 2 replay'}</strong> · {session.config.recording_origin ? 'actual readings, not live sensor data' : 'scripted demonstration values, not live sensor readings'} · {replayTimes.length} time steps</span><button className="button button--quiet" onClick={() => {if(playing) setPlaying(false); else if((replayPosition || 0) >= replayTimes.length) {setReplayPosition(1); setPlaying(true);} else setPlaying(true);}}>{playing ? 'Pause replay' : (replayPosition || 0) >= replayTimes.length ? 'Replay from start' : 'Resume replay'}</button><label><span className="micro">RECORDED STEP</span><input aria-label="Demo replay position" type="range" min="1" max={replayTimes.length} value={Math.min(replayPosition || replayTimes.length, replayTimes.length)} onChange={event => {setPlaying(false); setReplayPosition(Number(event.target.value));}} /></label><time className="mono">{replayCutoff ? time(replayCutoff) : 'Reading replay'}</time></div>}
      {metrics.loading && <Loading label="Reading metric samples" />}{(metrics.error || snapshot.error || anomalies.error) && <ErrorBlock message={[metrics.error, snapshot.error, anomalies.error].filter(Boolean).map(error => error?.message).join(' · ')} onRetry={() => {metrics.retry(); snapshot.retry(); anomalies.retry();}} />}
      <div className="metric-grid metric-grid--six"><Metric label="CPU / SYSTEM" value={cpu == null ? 'Unavailable' : `${cpu.toFixed(1)}%`} detail="system.cpu.utilization_pct" /><Metric label="MEMORY / REPORTED" value={memory == null ? 'Unavailable' : formatBytes(memory)} detail="Latest metric containing memory" /><Metric label="NETWORK RX" value={rx == null ? 'Unavailable' : `${formatRate(rx)} ${findUnit(displaySnapshot, 'rx')}`} detail="Latest received metric" /><Metric label="NETWORK TX" value={tx == null ? 'Unavailable' : `${formatRate(tx)} ${findUnit(displaySnapshot, 'tx')}`} detail="Latest sent metric" /><Metric label="DISK SERIES" value={disk} detail="Metric names matching disk" /><Metric label="ANOMALIES" value={anomalies.data ? visibleAnomalies.length : '—'} detail="API detections within shown replay time" tone={visibleAnomalies.length ? 'tone-warn' : ''} /></div>
      <div className="chart-grid"><Panel title="System & process" meta="SCOPE / SYSTEM · PROCESS">{chartFor('SYSTEM', 'System')}</Panel><Panel title="Network interfaces" meta="SCOPE / NETWORK">{chartFor('NETWORK', 'Network')}</Panel><Panel title="Disk I/O" meta="SCOPE / DISK">{chartFor('DISK', 'Disk')}</Panel><Panel title="Metric summary" meta={`${visibleSamples.length} SAMPLES / ${Object.keys(displaySnapshot).length} CURRENT METRICS`}><div className="table-wrap"><table><thead><tr><th>METRIC</th><th>VALUE</th><th>UNIT</th><th>SCOPE</th><th>TIMESTAMP</th><th>LABELS</th></tr></thead><tbody>{Object.values(displaySnapshot).map(item => <tr key={item.metric_name}><td>{item.metric_name}</td><td className="mono">{item.value}</td><td>{item.unit || '—'}</td><td>{item.metric_category}</td><td>{time(item.timestamp_utc)}</td><td>{JSON.stringify(item.labels)}</td></tr>)}</tbody></table>{!Object.keys(displaySnapshot).length && <Empty title="No metric snapshot" detail="The selected session has no samples." />}</div></Panel></div>
      <div className="trace-grid"><Panel title="Anomaly timeline" meta={`${visibleAnomalies.length} RECORDED`} className="panel--wide">{visibleAnomalies.length ? <div className="finding-list">{visibleAnomalies.map(item => <div className="finding-row finding-row--static" key={item.anomaly_id}><span className={`severity severity--${item.severity}`}>{item.severity}</span><strong>{item.anomaly_type.replaceAll('_', ' ')} · {item.metric_name || 'metric'}</strong><small>{time(item.timestamp_utc)} · {item.detection_method} · observed {item.observed_value ?? '—'} {item.metric_name ? findUnit(displaySnapshot, item.metric_name) : ''}; expected {item.expected_value ?? '—'}</small><p>{item.description}</p></div>)}</div> : <Empty title="No anomalies recorded" detail="An empty API result means no anomaly records were stored for this session." />}</Panel><Panel title="Process and collector context" meta="FROM SESSION + SAMPLE LABELS"><div className="condition-list"><div><span>Host / collector</span><strong className="mono">{session.host_id}</strong></div><div><span>Environment</span><strong className="mono">{session.environment}</strong></div><div><span>Process / PID</span><strong className="mono">{findLabel(displaySnapshot, 'comm') || 'Not reported'} / {findLabel(displaySnapshot, 'pid') || 'Not reported'}</strong></div><div><span>Interface</span><strong className="mono">{findLabel(displaySnapshot, 'interface') || 'Not reported'}</strong></div><div><span>Latest sample</span><strong className="mono">{visibleSamples.length ? time(visibleSamples.at(-1)?.timestamp_utc) : 'Unavailable'}</strong></div><div><span>Mode / detection method</span><strong className="mono">{session.source_scope} / {[...new Set(visibleAnomalies.map(item => item.detection_method))].join(', ') || 'No anomaly method recorded'}</strong></div></div></Panel></div>
      <Panel title="Network investigation" meta={investigation?.analysis_mode || 'RULE-BASED API ANALYSIS'}><div className="rca-toolbar"><p>Stored evidence-linked investigation is shown for this session. New analyses require an authorized operator token.</p>{hasBearerToken() && <button className="button button--primary" onClick={() => void runRca()}>Analyze network session</button>}</div>{investigation && <div className="rca-result"><div><State kind="warn">{investigation.analysis_mode}</State><span className={`severity severity--${investigation.severity}`}>{investigation.severity}</span><h3>{investigation.incident_summary}</h3><p>{investigation.uncertainty_and_limitations}</p></div><div><h4>Suspected causes</h4>{investigation.suspected_root_causes.map((cause, index) => <p key={index}>{cause}</p>)}<h4>Recommended actions</h4>{investigation.recommended_remediations.map((item, index) => <p key={index}>{item}</p>)}</div></div>}</Panel>
    </>}
  </>;
}

function chartColor(name: string) { const value = name.toLowerCase(); if (value.includes('cpu')) return '#c8d1ad'; if (value.includes('memory')) return '#d7ac68'; if (value.includes('tx') || value.includes('sent')) return '#86a9a0'; return '#98a9c0'; }
function formatBytes(value: number) { return value > 1024 * 1024 ? `${(value / 1024 / 1024).toFixed(1)} MiB` : `${(value / 1024).toFixed(1)} KiB`; }
function formatRate(value: number) { return value > 1e6 ? `${(value / 1e6).toFixed(2)}M` : value > 1e3 ? `${(value / 1e3).toFixed(1)}k` : String(value); }
function findUnit(snapshot: Record<string, MetricSample> | undefined, key: string) { return Object.values(snapshot || {}).find(value => value.metric_name.toLowerCase().includes(key.toLowerCase()))?.unit || ''; }
function findLabel(snapshot: Record<string, MetricSample> | undefined, key: string) { const item = Object.values(snapshot || {}).find(value => value.labels?.[key] != null); const label = item?.labels[key]; return label == null ? '' : String(label); }
