import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { __setDemoModeForTests } from '@/lib/demoMode';
import { DetectionCatalog } from './DetectionCatalog';

const rule = {
  id: 'review-rule', name: 'Review-only community rule', description: 'A catalog fixture.',
  author: 'Catalog reviewer', install_count: 0, rating: 0, rating_count: 0,
  status: 'approved', submitted_at: '2026-12-01T00:00:00Z',
};
const nativeFetch = globalThis.fetch;
let server: Server;
let origin: string;
let catalogStatus = 200;
let detailStatus = 200;
let requests: Array<{ method: string; path: string }> = [];

beforeAll(async () => {
  // Keep the real apiFetch and HTTP transport; only the remote service's
  // responses are fixtures. This is not a deployed API or a browser test.
  server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    requests.push({ method: req.method ?? 'GET', path });
    res.setHeader('Content-Type', 'application/json');
    if (path === '/api/v1/community/detections') {
      res.statusCode = catalogStatus;
      res.end(JSON.stringify({ items: [rule], total: 1, page: 1, page_size: 24 }));
    } else if (path === '/api/v1/community/detections/review-rule') {
      res.statusCode = detailStatus;
      res.end(JSON.stringify({ ...rule, sigma_yaml: 'title: Review-only community rule' }));
    } else {
      // An old UI must not turn even a successful stub response into an
      // installed label: this server has no installation capability.
      res.end(JSON.stringify({ message: 'No installation performed' }));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

beforeEach(() => {
  catalogStatus = 200;
  detailStatus = 200;
  requests = [];
  __setDemoModeForTests(false);
  vi.stubGlobal('fetch', (input: string | URL | Request, init?: RequestInit) =>
    nativeFetch(new URL(String(input), origin), init));
});

afterEach(() => {
  cleanup();
  __setDemoModeForTests(null);
  vi.unstubAllGlobals();
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

describe('community detection installation availability', () => {
  it('discloses unavailability and never sends an install request', async () => {
    render(<DetectionCatalog />);
    await screen.findByText(rule.name);

    expect(screen.getByText(/installation is not available/i)).toBeInTheDocument();
    const install = screen.getByRole('button', { name: 'Install unavailable' });
    expect(install).toBeDisabled();
    await userEvent.click(install);

    expect(requests.some((request) => request.method === 'POST')).toBe(false);
    expect(screen.queryByText('✓ Installed')).not.toBeInTheDocument();
  });

  it('keeps rule content review available from the keyboard', async () => {
    const user = userEvent.setup();
    render(<DetectionCatalog />);
    const disclosure = await screen.findByRole('button', { name: `View rule: ${rule.name}` });
    disclosure.focus();

    await user.keyboard('{Enter}');

    expect(await screen.findByText('title: Review-only community rule')).toBeInTheDocument();
    expect(disclosure).toHaveAttribute('aria-expanded', 'true');
    await user.keyboard(' ');
    expect(screen.queryByText('title: Review-only community rule')).not.toBeInTheDocument();
    expect(disclosure).toHaveAttribute('aria-expanded', 'false');
  });

  it('shows a failed content read without claiming installation', async () => {
    detailStatus = 503;
    render(<DetectionCatalog />);
    await userEvent.click(await screen.findByRole('button', { name: `View rule: ${rule.name}` }));

    expect(await screen.findByText('Failed to load rule content.')).toBeInTheDocument();
    expect(screen.queryByText('✓ Installed')).not.toBeInTheDocument();
    expect(requests.every((request) => request.method === 'GET')).toBe(true);
  });

  it('retains the catalog error and retry path', async () => {
    catalogStatus = 503;
    render(<DetectionCatalog />);
    const retry = await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByText(rule.name)).not.toBeInTheDocument();
    catalogStatus = 200;

    await userEvent.click(retry);

    expect(await screen.findByText(rule.name)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Install unavailable' })).toBeDisabled();
  });
});
