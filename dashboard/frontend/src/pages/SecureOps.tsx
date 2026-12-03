import { useState } from 'react';
import { api, authorizedText, endpoints } from '../api/client';
import type { AgentRun, Proposal, SecurityFinding } from '../api/types';
import { Empty, ErrorBlock, Loading, Metric, PageTitle, Panel, State, shortId, time, useApi } from '../components/Shared';

export default function SecureOps({authorized}: {authorized: boolean}) {
  const overview = useApi(signal => endpoints.securityOverview(signal), [], 30000);
  const findings = useApi(signal => authorized ? endpoints.findings(signal) : Promise.resolve([] as SecurityFinding[]), [authorized]);
  const runs = useApi(signal => authorized ? endpoints.agentRuns(signal) : Promise.resolve([] as AgentRun[]), [authorized]);
  const proposals = useApi(signal => authorized ? endpoints.proposals(signal) : Promise.resolve([] as Proposal[]), [authorized]);
  const [selectedRun, setSelectedRun] = useState('');
  const [timeline, setTimeline] = useState<Array<Record<string, unknown>> | null>(null);
  const [reviewer, setReviewer] = useState('');
  const [target, setTarget] = useState('.');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const run = runs.data?.find(item => item.run_id === selectedRun) || runs.data?.[0];
  const visibleFindings = (findings.data || []).filter(item => `${item.title} ${item.severity} ${item.category} ${item.file_path} ${item.scanner_name}`.toLowerCase().includes(filter.toLowerCase()));
  const associated = (proposals.data || []).filter(item => !run || item.run_id === run.run_id);
  const authorizedErrors = [findings.error, runs.error, proposals.error].filter(Boolean);
  const retry = () => {findings.retry(); runs.retry(); proposals.retry(); overview.retry();};

  const startReadOnly = async () => {
    setBusy(true); setMessage(''); setError('');
    try { const result = await api<AgentRun>('/api/v3/agent/run', {method: 'POST', body: JSON.stringify({target_path: target, mode: 'READ_ONLY'})}); setMessage(`Read-only run ${result.run_id} finished in state ${result.current_state}.`); setSelectedRun(result.run_id); retry(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
    finally { setBusy(false); }
  };
  const review = async (proposalId: string, decision: 'approve' | 'reject') => {
    if (!reviewer.trim()) { setError('Enter an authenticated reviewer name before recording a decision.'); return; }
    setBusy(true); setError(''); setMessage('');
    try { await api(`/api/v3/agent/proposals/${encodeURIComponent(proposalId)}/${decision}`, {method: 'POST', body: JSON.stringify({approver: reviewer.trim()})}); setMessage(`Proposal ${shortId(proposalId)} ${decision}d.`); proposals.retry(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
    finally { setBusy(false); }
  };
  const apply = async (proposalId: string) => {
    if (!reviewer.trim()) { setError('Enter an authenticated reviewer name before applying an approved proposal.'); return; }
    setBusy(true); setError(''); setMessage('');
    try { const result = await api<Record<string, unknown>>(`/api/v3/agent/proposals/${encodeURIComponent(proposalId)}/apply`, {method: 'POST'}); setMessage(`Application result: ${JSON.stringify(result)}`); proposals.retry(); runs.retry(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
    finally { setBusy(false); }
  };
  const showTimeline = async (runId: string) => { setSelectedRun(runId); setError(''); try { setTimeline(await endpoints.timeline(runId)); } catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); } };
  const downloadReport = async () => {
    setError('');
    try {
      const response = await authorizedText('/api/v3/security/report');
      const blob = new Blob([response], {type: 'text/markdown'}); const url = URL.createObjectURL(blob);
      const link = document.createElement('a'); link.href = url; link.download = 'confluence-security-report.md'; link.click(); URL.revokeObjectURL(url);
    } catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
  };

  return <><PageTitle index="04" kicker="MODULE / BOUNDED SECURITY INVESTIGATION" title="SecureOps Agent" intro="Public posture is aggregate only. Finding evidence, run details, proposals and actions require an authenticated API token." />
    {overview.loading && <Loading label="Reading aggregate security posture" />}{overview.error && <ErrorBlock message={overview.error.message} onRetry={overview.retry} />}
    <div className="metric-grid metric-grid--six"><Metric label="FINDINGS" value={overview.data?.total_findings ?? '—'} detail="Aggregate public count" /><Metric label="CRITICAL" value={overview.data?.by_severity.CRITICAL ?? '—'} detail="Stored findings" tone="tone-critical" /><Metric label="HIGH" value={overview.data?.by_severity.HIGH ?? '—'} detail="Stored findings" tone="tone-warn" /><Metric label="OPEN" value={overview.data?.by_status.OPEN ?? '—'} detail="Stored state" /><Metric label="SCANNERS" value={Object.keys(overview.data?.by_scanner || {}).length} detail={Object.keys(overview.data?.by_scanner || {}).join(', ') || 'No scanner finding yet'} /><Metric label="UPDATED" value={overview.data ? time(overview.data.timestamp_utc) : '—'} detail="API aggregate timestamp" /></div>
    {error && <div className="inline-error">{error}</div>}{message && <div className="inline-message">{message}</div>}
    {!authorized && <Panel title="Evidence access restricted" meta="AUTH REQUIRED"><p className="callout-copy">Anonymous visitors can see severity totals only. Enter an API token on the Connection page to inspect source evidence, timelines, proposals and authenticated report downloads.</p><a className="button button--primary" href="/connection">Configure API authorization ↗</a></Panel>}
    <Panel title="Verified historical Task 3 run" meta="READ-ONLY / AUTHENTICATED SCANNER RECORD"><p>Actual isolated fixture scan and agent validation recorded in the project handover, including scanner provenance, rollback history and the review-only remediation PR. No current findings are inferred from this historical record.</p><a href="https://github.com/pooja-ramdas/Confluence/blob/main/docs/SECUREOPS-DEMO.md" target="_blank" rel="noreferrer">Read verified run record ↗</a><span> · </span><a href="https://github.com/pooja-ramdas/Confluence/pull/1" target="_blank" rel="noreferrer">Review the real demo PR ↗</a></Panel>
    {authorized && <>
      {authorizedErrors.length > 0 && <ErrorBlock message={authorizedErrors.map(item => item?.message).join(' · ')} onRetry={retry} />}
      <div className="agent-control"><div><div className="eyebrow">AUTHORIZED OPERATION / READ ONLY</div><strong>Start bounded repository investigation</strong><p>The API is configured against its fixed authorized repository. This control sends only a validated repository-relative target and READ_ONLY mode.</p></div><label className="field"><span className="micro">REPOSITORY RELATIVE TARGET</span><input value={target} onChange={event => setTarget(event.target.value)} /></label><button className="button button--primary" disabled={busy || !target.trim()} onClick={() => void startReadOnly()}>{busy ? 'Running…' : 'Start read-only scan'}</button></div>
      <div className="secure-grid"><Panel title="Searchable findings" meta={`${visibleFindings.length} LOADED / 500 MAX`}><label className="field field--search"><span className="micro">FILTER</span><input value={filter} onChange={event => setFilter(event.target.value)} placeholder="rule, path, category, severity…" /></label><div className="table-wrap"><table><thead><tr><th>SEVERITY</th><th>FINDING</th><th>RULE / SCANNER</th><th>LOCATION</th><th>STATUS</th></tr></thead><tbody>{visibleFindings.map(item => <tr key={item.finding_id}><td><span className={`severity severity--${item.severity}`}>{item.severity}</span></td><td><strong>{item.title}</strong><small>{item.category} · {item.cve_id || item.cwe_id || 'No CVE/CWE reported'}</small><details className="finding-detail"><summary>Evidence and recommendation</summary><p>{item.description}</p><pre>{redact(item.evidence)}</pre><p>{item.remediation || 'No scanner remediation provided.'}</p><small>First {time(item.first_detected_utc)} · Last {time(item.last_detected_utc)}</small></details></td><td>{item.rule_id}<small>{item.scanner_name}</small></td><td><code>{item.file_path || '—'}{item.line_number ? `:${item.line_number}` : ''}</code></td><td>{item.status}</td></tr>)}</tbody></table>{!findings.loading && !visibleFindings.length && <Empty title="No findings available" detail={filter ? 'No finding matches this search.' : 'The authenticated findings endpoint returned an empty collection.'} />}</div></Panel>
        <Panel title="Agent runs" meta={`${runs.data?.length || 0} STORED RUNS`}><div className="run-list">{(runs.data || []).map(item => <button key={item.run_id} className={`run-row ${run?.run_id === item.run_id ? 'run-row--selected' : ''}`} onClick={() => void showTimeline(item.run_id)}><span className="mono">{time(item.started_at_utc)}</span><strong>{item.repository} / {item.current_state}</strong><small>{shortId(item.run_id)} · {item.tool_call_count} tool calls · {item.findings_count} findings</small>{item.pr_url && <a href={item.pr_url} onClick={event => event.stopPropagation()} target="_blank" rel="noreferrer">Review PR ↗</a>}</button>)}{!runs.loading && !runs.data?.length && <Empty title="No runs recorded" detail="Run a read-only scan to create an audited execution." />}</div></Panel></div>
      <div className="secure-grid"><Panel title="Run state and tool audit" meta={run ? `${run.mode} / ${shortId(run.run_id)}` : 'SELECT A RUN'}>{run ? <><div className="timeline-steps">{run.state_history.map((step, index) => <div className="timeline-step" key={`${step.to_state}-${index}`}><span className="timeline-count mono">{String(index + 1).padStart(2, '0')}</span><strong>{step.to_state}</strong><time>{time(step.timestamp_utc)}</time><p>{step.reason}</p></div>)}</div><div className="table-wrap"><table><thead><tr><th>TOOL</th><th>RESULT</th><th>STATUS</th><th>DURATION</th></tr></thead><tbody>{(timeline || []).map((item, index) => <tr key={String(item.call_id || index)}><td>{String(item.tool_name || 'tool')}</td><td>{String(item.result_summary || '—')}</td><td>{String(item.status || '—')}</td><td>{String(item.duration_ms || '—')} ms</td></tr>)}</tbody></table>{timeline && !timeline.length && <Empty title="No tool calls" detail="The run returned no audit rows." />}</div><div className="run-summary"><span>BEFORE / AFTER</span><strong>{run.resolved_count} resolved · {run.findings_count} findings observed</strong><small>Counts are API run fields. Patch validation details are shown only when returned by audited tool results.</small></div>{run.pr_url && <a href={run.pr_url} target="_blank" rel="noreferrer">Open remediation review PR ↗</a>}</> : <Empty title="Select an agent run" detail="Run transitions and validation events load from the authenticated timeline endpoint." />}</Panel>
        <Panel title="Remediation proposals" meta={`${associated.length} API RECORDS`}><label className="field"><span className="micro">REVIEWER IDENTITY</span><input value={reviewer} onChange={event => setReviewer(event.target.value)} placeholder="Your authenticated reviewer name" autoComplete="off" /></label>{associated.map(proposal => <article className="proposal" key={proposal.proposal_id}><div className="proposal-head"><strong>{proposal.target_file}</strong><State kind={proposal.status === 'APPROVED' ? 'good' : proposal.status === 'REJECTED' || proposal.status === 'ROLLED_BACK' ? 'bad' : 'warn'}>{proposal.status}</State></div><p>{proposal.explanation}</p><pre className="diff">{redact(proposal.diff_patch)}</pre><small>Risk {proposal.risk_level} · requires approval {String(proposal.requires_approval)} · {time(proposal.created_at_utc)}</small><div className="proposal-actions">{proposal.status === 'PENDING_APPROVAL' && <><button className="button button--quiet" disabled={busy} onClick={() => void review(proposal.proposal_id, 'reject')}>Reject</button><button className="button button--primary" disabled={busy} onClick={() => void review(proposal.proposal_id, 'approve')}>Approve</button></>}{proposal.status === 'APPROVED' && <button className="button button--primary" disabled={busy} onClick={() => void apply(proposal.proposal_id)}>Apply in isolated worktree</button>}</div></article>)}{!proposals.loading && !associated.length && <Empty title="No proposals for this run" detail="Proposals appear only when the agent produced an evidence-linked change." />}</Panel></div>
      <div className="secure-actions"><button className="button button--quiet" onClick={() => void downloadReport()}>Download authenticated security report ↓</button><State kind="good">Evidence remains behind API authorization</State></div>
    </>}
  </>;
}

function redact(value: string) { return value.replace(/(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:api[_-]?key|token|password)\s*[:=]\s*)[^\s,;]+/gi, '$1[REDACTED]').slice(0, 12000); }
