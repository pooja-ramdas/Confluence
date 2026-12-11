import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, hasBearerToken, requireApiBase, setBearerToken } from './client';

afterEach(() => { setBearerToken(''); vi.restoreAllMocks(); localStorage.clear(); });

describe('API authorization handling', () => {
  it('fails clearly when production has no API origin', () => {
    expect(() => requireApiBase(true, '')).toThrow('Backend API URL is not configured');
  });
  it('holds bearer credentials in memory and attaches them only to API requests', async () => {
    setBearerToken('operator-session-token');
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ok: true}), {status: 200, headers: {'Content-Type': 'application/json'}}));
    await expect(api<{ok: boolean}>('/api/v3/security/findings')).resolves.toEqual({ok: true});
    expect(fetchMock.mock.calls[0][1]?.headers).toBeInstanceOf(Headers);
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('Authorization')).toBe('Bearer operator-session-token');
    expect(hasBearerToken()).toBe(true);
    expect(localStorage.length).toBe(0);
  });

  it('surfaces backend authorization failures without caching response details', async () => {
    setBearerToken('bad-token');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({detail: 'Unauthorized'}), {status: 401, headers: {'Content-Type': 'application/json'}}));
    await expect(api('/api/v3/security/findings')).rejects.toMatchObject({status: 401, message: 'Unauthorized'});
    expect(localStorage.length).toBe(0);
  });
});
