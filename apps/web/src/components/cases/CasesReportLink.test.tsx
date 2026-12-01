import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { __setDemoModeForTests } from '@/lib/demoMode';

// These independent panels are outside the case-card navigation being tested.
vi.mock('./AnalystWorkload', () => ({ AnalystWorkload: () => null }));
vi.mock('@/components/saved-views/SavedViewsBar', () => ({ SavedViewsBar: () => null }));

import { CasesView } from './CasesView';

const nativeFetch = globalThis.fetch;
let server: Server;
let origin: string;
const cases = [
  {
    id: '00000000-0000-0000-0000-000000000041', case_number: 'INC-2026-0041',
    title: 'Case with a human-readable number', severity: 'high', status: 'investigating',
    created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: '00000000-0000-0000-0000-000000000042',
    title: 'Case without a human-readable number', severity: 'medium', status: 'new',
    created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
  },
];

beforeAll(async () => {
  // The real casesApi/SWR path consumes a loopback HTTP fixture. Browser
  // navigation and the destination's PDF generation are separate checks.
  server = createServer((_req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ cases, total: cases.length }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

beforeEach(() => {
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

function renderCases() {
  render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false, revalidateOnFocus: false }}>
      <CasesView />
    </SWRConfig>,
  );
}

describe('case-card report navigation', () => {
  it('opens the real report tab for the selected case number', async () => {
    renderCases();

    const report = await screen.findByRole('link', { name: `View Report for ${cases[0].title}` });

    expect(report).toHaveAttribute('href', '/cases/INC-2026-0041?tab=report');
    expect(screen.queryByRole('button', { name: /Export Report/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/Incident report generated/)).not.toBeInTheDocument();
  });

  it('uses the case UUID when no case number is available', async () => {
    renderCases();

    const report = await screen.findByRole('link', { name: `View Report for ${cases[1].title}` });

    expect(report).toHaveAttribute('href', `/cases/${cases[1].id}?tab=report`);
    expect(report.parentElement?.closest('a')).toBeNull();
  });

  it('keeps the report link in the keyboard path beside the case link', async () => {
    const user = userEvent.setup();
    renderCases();
    const detail = await screen.findByRole('link', { name: cases[0].title });
    const report = screen.getByRole('link', { name: `View Report for ${cases[0].title}` });
    detail.focus();

    await user.tab();

    expect(report).toHaveFocus();
    expect(report).toBeVisible();
    expect(report.parentElement?.closest('a')).toBeNull();
  });
});
