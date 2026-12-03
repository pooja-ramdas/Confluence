import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from './App';

afterEach(() => { vi.unstubAllGlobals(); localStorage.clear(); });

describe('dashboard navigation', () => {
  it('opens the system overview and renders honest empty data states', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const body = url.endsWith('/health/ai-provider') ? {provider: 'offline', status: 'offline', connectivity_checked: false} : url.endsWith('/health') ? {status: 'healthy'} : url.endsWith('/ready') ? {status: 'ready', database: 'ok'} : [];
      return new Response(JSON.stringify(body), {status: 200, headers: {'Content-Type': 'application/json'}});
    }));
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole('heading', {name: /see the system/i})).toBeTruthy();
    await user.click(screen.getByRole('link', {name: /explore system overview/i}));
    expect(await screen.findByRole('heading', {name: 'System overview'})).toBeTruthy();
    expect(await screen.findByText('No correlated records')).toBeTruthy();
    expect(screen.getByRole('link', {name: /calltrace/i})).toBeTruthy();
  });
});
