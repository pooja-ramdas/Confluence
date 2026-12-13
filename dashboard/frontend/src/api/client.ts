import type { AgentRun, Anomaly, CallTreeNode, Investigation, MemoryStats, MetricSample, NetwatchSession, Proposal, SecurityFinding, SecurityOverview, TraceEvent, TraceSession } from './types';

export const DEFAULT_API_BASE = import.meta.env.VITE_API_BASE_URL ?? (import.meta.env.PROD ? '' : 'http://localhost:8000');
export function getApiBase() { return (localStorage.getItem('confluence.apiBase') || DEFAULT_API_BASE).replace(/\/$/, ''); }
export function requireApiBase(production = import.meta.env.PROD, base = getApiBase()) {
  if (production && !base) throw new ApiError('Backend API URL is not configured. Set VITE_API_BASE_URL in the frontend deployment or configure an API origin in Connection settings.');
  return base;
}
export function setApiBase(value: string) { localStorage.setItem('confluence.apiBase', value.trim().replace(/\/$/, '')); }
let bearerToken = '';
export function setBearerToken(value: string) { bearerToken = value.trim(); }
export function hasBearerToken() { return bearerToken.length > 0; }

// Resolve DNS/TLS while the frontend boots so the first API request can start sooner.
try {
  const origin = new URL(getApiBase(), window.location.href).origin;
  if (origin !== window.location.origin && !document.head.querySelector(`link[rel="preconnect"][href="${origin}"]`)) {
    const hint = document.createElement('link');
    hint.rel = 'preconnect'; hint.href = origin; hint.crossOrigin = 'anonymous';
    document.head.appendChild(hint);
  }
} catch { /* An unset production API origin is reported by the normal API error state. */ }

export class ApiError extends Error {
  constructor(message: string, public status = 0) { super(message); this.name = 'ApiError'; }
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const base = requireApiBase();
  const headers = new Headers(options.headers);
  if (bearerToken) headers.set('Authorization', `Bearer ${bearerToken}`);
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  let response: Response;
  try { response = await fetch(`${base}${path}`, { ...options, headers }); }
  catch (error) { throw new ApiError(error instanceof Error ? error.message : 'Backend unavailable'); }
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try { const body = await response.json() as {detail?: string}; message = body.detail || message; } catch { /* response may be non-JSON */ }
    throw new ApiError(message, response.status);
  }
  return response.json() as Promise<T>;
}

export async function download(path: string, filename: string) {
  const base = requireApiBase();
  const headers = new Headers(); if (bearerToken) headers.set('Authorization', `Bearer ${bearerToken}`);
  let response: Response;
  try { response = await fetch(`${base}${path}`, { headers }); }
  catch (error) { throw new ApiError(error instanceof Error ? error.message : 'Backend unavailable'); }
  if (!response.ok) throw new ApiError(`${response.status} ${response.statusText}`, response.status);
  const url = URL.createObjectURL(await response.blob());
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename; anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function authorizedText(path: string): Promise<string> {
  const base = requireApiBase();
  const headers = new Headers(); if (bearerToken) headers.set('Authorization', `Bearer ${bearerToken}`);
  let response: Response;
  try { response = await fetch(`${base}${path}`, {headers}); }
  catch (error) { throw new ApiError(error instanceof Error ? error.message : 'Backend unavailable'); }
  if (!response.ok) throw new ApiError(`${response.status} ${response.statusText}`, response.status);
  return response.text();
}

export const endpoints = {
  platformStatus: (signal?: AbortSignal) => api<{status: string; database: string; timestamp_utc: string; environment: string; ai: {provider: string; status: string; model?: string | null; connectivity_checked: boolean}}>('/api/v1/platform/status', {signal}),
  health: (signal?: AbortSignal) => api<{status: string; timestamp_utc: string; environment: string}>('/health', {signal}),
  ready: (signal?: AbortSignal) => api<{status: string; database: string; timestamp_utc: string}>('/ready', {signal}),
  aiProvider: (signal?: AbortSignal) => api<{provider: string; status: string; model?: string | null; connectivity_checked: boolean}>('/health/ai-provider', {signal}),
  traceSessions: (signal?: AbortSignal) => api<TraceSession[]>('/api/v1/traces/sessions?limit=200', {signal}),
  traceEvents: (id: string, signal?: AbortSignal) => api<TraceEvent[]>(`/api/v1/traces/sessions/${encodeURIComponent(id)}/events?limit=10000`, {signal}),
  callTree: (id: string, signal?: AbortSignal) => api<CallTreeNode[]>(`/api/v1/traces/sessions/${encodeURIComponent(id)}/call-tree`, {signal}),
  memory: (id: string, signal?: AbortSignal) => api<MemoryStats>(`/api/v1/traces/sessions/${encodeURIComponent(id)}/memory-stats`, {signal}),
  rca: (id: string) => api<Investigation>(`/api/v1/rca/analyze?session_id=${encodeURIComponent(id)}&force_offline=true`, {method: 'POST'}),
  traceReport: (id: string, signal?: AbortSignal) => api<import('./types').TraceReport>(`/api/v1/reports/${encodeURIComponent(id)}`, {signal}),
  netwatchSessions: (scope?: string, signal?: AbortSignal) => api<NetwatchSession[]>(`/api/v2/sessions?limit=200${scope ? `&source_scope=${scope}` : ''}`, {signal}),
  metrics: (id: string, signal?: AbortSignal) => api<{session_id: string; count: number; samples: MetricSample[]}>(`/api/v2/sessions/${encodeURIComponent(id)}/timeseries?limit=5000&downsample_step=2`, {signal}),
  snapshot: (id: string, signal?: AbortSignal) => api<Record<string, MetricSample>>(`/api/v2/sessions/${encodeURIComponent(id)}/snapshot`, {signal}),
  anomalies: (id?: string, signal?: AbortSignal) => api<{count: number; anomalies: Anomaly[]}>(`/api/v2/anomalies?limit=500${id ? `&session_id=${encodeURIComponent(id)}` : ''}`, {signal}),
  networkRca: (id: string) => api<Investigation>(`/api/v2/rca/network/${encodeURIComponent(id)}`),
  networkInvestigation: (id: string, signal?: AbortSignal) => api<Investigation>(`/api/v2/sessions/${encodeURIComponent(id)}/investigation`, {signal}),
  securityOverview: (signal?: AbortSignal) => api<SecurityOverview>('/api/v3/security/overview', {signal}),
  findings: (signal?: AbortSignal) => api<SecurityFinding[]>('/api/v3/security/findings?limit=500', {signal}),
  agentRuns: (signal?: AbortSignal) => api<AgentRun[]>('/api/v3/agent/runs?limit=100', {signal}),
  timeline: (id: string) => api<Array<Record<string, unknown>>>(`/api/v3/agent/runs/${encodeURIComponent(id)}/timeline`),
  proposals: (signal?: AbortSignal) => api<Proposal[]>('/api/v3/agent/proposals', {signal}),
};

export function subscribeLiveMetrics(sessionId: string | undefined, onSamples: (samples: MetricSample[]) => void, onState: (connected: boolean) => void) {
  const query = sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : '';
  let base: string;
  try { base = requireApiBase(); } catch { onState(false); return () => undefined; }
  const source = new EventSource(`${base}/api/v2/live/stream${query}`);
  source.onopen = () => onState(true);
  source.onmessage = (event) => { try { onSamples(JSON.parse(event.data) as MetricSample[]); } catch { /* ignore malformed stream frame */ } };
  source.onerror = () => onState(false);
  return () => source.close();
}
