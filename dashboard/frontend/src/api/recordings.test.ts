import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const route = '/api/v1/traces/sessions?limit=200';
const report = '/api/v1/reports/public-demo-trace-normal/pdf';
const listAsset = `/recorded-data/data/${'a'.repeat(64)}.json`;
const reportAsset = `/recorded-data/data/${'b'.repeat(64)}.pdf`;
const manifest = {schema_version: 1, api_origin: 'https://api.example.test', resources: {[route]: listAsset}, reports: {[report]: reportAsset}};
const json = (value: unknown) => new Response(JSON.stringify(value), {headers: {'Content-Type': 'application/json'}});

beforeEach(() => { vi.resetModules(); localStorage.setItem('confluence.apiBase', manifest.api_origin); });
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.useRealTimers(); localStorage.clear(); });

describe('public recorded artifacts', () => {
  it('serves recorded data without contacting the backend and deduplicates asset reads', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/recorded-data/manifest.json') return json(manifest);
      if (url === listAsset) return json([{session_id: 'public-demo-trace-normal'}]);
      throw new Error('Backend unavailable');
    });
    vi.stubGlobal('fetch', fetchMock);
    const {api} = await import('./client');
    const [first, second] = await Promise.all([api(route), api(route)]);
    expect(first).toEqual([{session_id: 'public-demo-trace-normal'}]);
    expect(second).toEqual(first);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('keeps authenticated and nonrecorded requests on the backend', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => json({private: String(input).includes(route)}));
    vi.stubGlobal('fetch', fetchMock);
    const {api, setBearerToken} = await import('./client');
    setBearerToken('test-operator-token');
    await expect(api(route)).resolves.toEqual({private: true});
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(route);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('downloads the stored PDF without a backend request', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => String(input).endsWith('manifest.json')
      ? json(manifest) : new Response('%PDF-1.4\n%%EOF', {headers: {'Content-Type': 'application/pdf'}}));
    vi.stubGlobal('fetch', fetchMock);
    const create = vi.fn(() => 'blob:recorded');
    const revoke = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', {configurable: true, value: create});
    Object.defineProperty(URL, 'revokeObjectURL', {configurable: true, value: revoke});
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      expect(this.download).toBe('calltrace-normal.pdf');
    });
    const {download} = await import('./client');
    await download(report, 'calltrace-normal.pdf');
    expect(click).toHaveBeenCalledOnce();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(revoke).not.toHaveBeenCalled();
    vi.runAllTimers();
    expect(revoke).toHaveBeenCalledWith('blob:recorded');
  });
});
