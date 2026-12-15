import type { AgentRun, Anomaly, CallTreeNode, Investigation, MemoryStats, MetricSample, NetwatchSession, Proposal, SecurityFinding, SecurityOverview, TraceEvent, TraceSession } from './types';

export const DEFAULT_API_BASE = import.meta.env.VITE_API_BASE_URL ?? (import.meta.env.PROD ? '' : 'http://localhost:8000');
export function getApiBase() { return (localStorage.getItem('confluence.apiBase') || DEFAULT_API_BASE).replace(/\/$/, ''); }
export function requireApiBase(production = import.meta.env.PROD, base = getApiBase()) {
  if (production && !base) throw new ApiError('Backend API URL is not configured. Set VITE_API_BASE_URL in the frontend deployment or configure an API origin in Connection settings.');
  return base;
}
export function setApiBase(value: string) {
  const next = value.trim().replace(/\/$/, '');
  if (next !== getApiBase()) { publicManifest = undefined; publicAssets.clear(); liveListData.clear(); }
  localStorage.setItem('confluence.apiBase', next);
}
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

type PublicRecordingManifest = {schema_version: number; api_origin: string; resources: Record<string, string>; reports: Record<string, string>};
let publicManifest: Promise<PublicRecordingManifest | null> | undefined;
const publicAssets = new Map<string, Promise<Response>>();
const liveListData = new Map<string, {value: unknown; at: number}>();
const liveListRefresh = new Set<string>();
const LIVE_SESSION_LIST = '/api/v2/sessions?limit=200&source_scope=LIVE';

function isRecordingRead(path: string) {
  return path.startsWith('/api/v1/traces/sessions') || path.startsWith('/api/v1/reports/') ||
    path.startsWith('/api/v2/sessions') || path.startsWith('/api/v2/anomalies') || path.startsWith('/api/v2/reports/');
}

async function getPublicManifest(): Promise<PublicRecordingManifest | null> {
  publicManifest ??= fetch('/recorded-data/manifest.json', {cache: 'no-cache'})
    .then(async response => {
      if (!response.ok) return null;
      const manifest = await response.json() as PublicRecordingManifest;
      return manifest.schema_version === 1 && manifest.api_origin === getApiBase() ? manifest : null;
    })
    .catch(() => null);
  return publicManifest;
}

async function readPublicRecording(path: string, report = false): Promise<Response | null> {
  const manifest = await getPublicManifest();
  const asset = (report ? manifest?.reports : manifest?.resources)?.[path];
  if (!asset || !/^\/recorded-data\/data\/[a-f0-9]{64}\.(json|html|pdf)$/.test(asset)) return null;
  try {
    let pending = publicAssets.get(asset);
    if (!pending) {
      pending = fetch(asset, {cache: 'force-cache'});
      publicAssets.set(asset, pending);
    }
    const response = await pending;
    if (!response.ok) { publicAssets.delete(asset); return null; }
    return response.clone();
  } catch { publicAssets.delete(asset); return null; }
}

function refreshLiveSessionList(path: string, base: string) {
  const cached = liveListData.get(path);
  if ((cached && Date.now() - cached.at < 10_000) || liveListRefresh.has(path)) return;
  liveListRefresh.add(path);
  void fetch(base + path).then(async response => {
    if (response.ok && getApiBase() === base) liveListData.set(path, {value: await response.json(), at: Date.now()});
  }).catch(() => undefined).finally(() => liveListRefresh.delete(path));
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const base = requireApiBase();
  const headers = new Headers(options.headers);
  if (bearerToken) headers.set('Authorization', `Bearer ${bearerToken}`);
  if (!bearerToken && (options.method || 'GET').toUpperCase() === 'GET' && isRecordingRead(path)) {
    if (path === LIVE_SESSION_LIST) {
      const current = liveListData.get(path);
      if (current && Date.now() - current.at < 25_000) {
        refreshLiveSessionList(path, base);
        return current.value as T;
      }
    }
    const snapshot = await readPublicRecording(path);
    if (snapshot) {
      if (path === LIVE_SESSION_LIST) refreshLiveSessionList(path, base);
      try { return await snapshot.json() as T; } catch { /* use the authoritative API if an asset is invalid */ }
    }
  }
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

function startDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = filename; anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  window.setTimeout(() => { anchor.remove(); URL.revokeObjectURL(url); }, 30_000);
}

export async function download(path: string, filename: string) {
  if (!bearerToken && isRecordingRead(path)) {
    const snapshot = await readPublicRecording(path, true);
    if (snapshot) { startDownload(await snapshot.blob(), filename); return; }
  }
  const base = requireApiBase();
  const headers = new Headers(); if (bearerToken) headers.set('Authorization', `Bearer ${bearerToken}`);
  let response: Response;
  try { response = await fetch(`${base}${path}`, { headers }); }
  catch (error) { throw new ApiError(error instanceof Error ? error.message : 'Backend unavailable'); }
  if (!response.ok) throw new ApiError(`${response.status} ${response.statusText}`, response.status);
  startDownload(await response.blob(), filename);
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
