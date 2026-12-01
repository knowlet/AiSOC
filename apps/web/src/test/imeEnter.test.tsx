/**
 * Dispatch through the rendered inputs, not a detached keyboard helper.
 * These component tests model composition key events; native IME event ordering
 * still needs an operating-system/browser walkthrough.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

const api = vi.hoisted(() => ({ fetch: vi.fn(), chat: vi.fn(), lookup: vi.fn() }));

vi.mock('next/navigation', () => ({
  usePathname: () => '/dashboard',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock('next/dynamic', () => ({ default: () => () => <div data-testid="editor" /> }));
vi.mock('swr', () => ({
  default: () => ({ data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }),
  mutate: vi.fn(),
}));
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    apiFetch: api.fetch,
    copilotApi: { ...actual.copilotApi, chat: api.chat },
    threatIntelApi: { ...actual.threatIntelApi, lookup: api.lookup },
  };
});

import { CopilotDock } from '@/components/copilot/CopilotDock';
import { CopilotView } from '@/components/copilot/CopilotView';
import { DetectionCatalog } from '@/components/detections/DetectionCatalog';
import { RuleEditor } from '@/components/detections/RuleEditor';
import { PlaybooksView } from '@/components/playbooks/PlaybooksView';
import { ThreatIntelView } from '@/components/threat-intel/ThreatIntelView';
import { SearchInput } from '../../../../packages/ui/src/components/SearchInput';

const composingKeys = [
  { label: 'active composition', isComposing: true, keyCode: 13 },
  { label: 'Safari confirmation after compositionend', isComposing: false, keyCode: 229 },
];

beforeEach(() => {
  vi.clearAllMocks();
  api.fetch.mockImplementation(async () => Response.json({ items: [], total: 0, page: 1, page_size: 20 }));
  api.chat.mockImplementation(() => new Promise(() => {}));
  api.lookup.mockImplementation(() => new Promise(() => {}));
});

describe.each(composingKeys)('$label', ({ isComposing, keyCode }) => {
  const confirm = (input: HTMLElement) => {
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter', isComposing, keyCode });
  };

  it.each(['dock', 'page'] as const)('does not send from the Copilot %s', async (surface) => {
    render(surface === 'dock' ? <CopilotDock /> : <CopilotView />);
    if (surface === 'dock') {
      await userEvent.click(screen.getByRole('button', { name: 'Open AI Copilot' }));
    }
    const input = screen.getByPlaceholderText(surface === 'dock' ? 'Ask Copilot…' : /Ask anything/);
    fireEvent.change(input, { target: { value: '調查異常登入' } });
    confirm(input);

    expect(api.chat).not.toHaveBeenCalled();
    expect(input).toHaveValue('調查異常登入');
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13, shiftKey: true });
    expect(api.chat).not.toHaveBeenCalled();
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13 });
    expect(api.chat).toHaveBeenCalledOnce();
    expect(api.chat).toHaveBeenCalledWith(expect.objectContaining({ message: '調查異常登入' }));
  });

  it('does not search the detection catalog', async () => {
    render(<DetectionCatalog />);
    await waitFor(() => expect(api.fetch).toHaveBeenCalledOnce());
    await screen.findByText(/No detection rules found/i);
    const input = screen.getByPlaceholderText('Search rules…');
    fireEvent.change(input, { target: { value: '登入' } });
    confirm(input);
    expect(api.fetch).toHaveBeenCalledTimes(1);
    expect(input).toHaveValue('登入');
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13 });
    expect(api.fetch).toHaveBeenCalledTimes(2);
    expect(String(api.fetch.mock.lastCall?.[0])).toContain('search=%E7%99%BB%E5%85%A5');
  });

  it('does not search community playbooks', async () => {
    render(<PlaybooksView />);
    await userEvent.click(screen.getByRole('button', { name: /^Community$/i }));
    await waitFor(() => expect(api.fetch).toHaveBeenCalledOnce());
    const input = screen.getByPlaceholderText('Search community playbooks…');
    fireEvent.change(input, { target: { value: '調查' } });
    confirm(input);
    expect(api.fetch).toHaveBeenCalledTimes(1);
    expect(input).toHaveValue('調查');
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13 });
    expect(api.fetch).toHaveBeenCalledTimes(2);
  });

  it('does not look up an unfinished indicator', () => {
    render(<ThreatIntelView />);
    const input = screen.getByPlaceholderText(/Enter IP, domain, hash, or URL/);
    fireEvent.change(input, { target: { value: '例子.example' } });
    confirm(input);
    expect(api.lookup).not.toHaveBeenCalled();
    expect(input).toHaveValue('例子.example');
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13 });
    expect(api.lookup).toHaveBeenCalledExactlyOnceWith('例子.example');
  });

  it('keeps a tag in the rule editor until an ordinary Enter commits it', () => {
    render(<RuleEditor mode="create" />);
    const input = screen.getByPlaceholderText('windows, lolbin, cloud');
    fireEvent.change(input, { target: { value: '登入' } });
    confirm(input);
    expect(input).toHaveValue('登入');
    expect(screen.queryByRole('button', { name: /登入/ })).not.toBeInTheDocument();
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13 });
    expect(input).toHaveValue('');
    expect(screen.getByRole('button', { name: /登入/ })).toBeInTheDocument();
  });

  it('does not invoke the shared search callback', () => {
    const onSearch = vi.fn();
    render(<SearchInput value="登入" onChange={vi.fn()} onSearch={onSearch} />);
    const input = screen.getByPlaceholderText('Search...');
    confirm(input);
    expect(onSearch).not.toHaveBeenCalled();
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 13 });
    expect(onSearch).toHaveBeenCalledExactlyOnceWith('登入');
  });
});

it('keeps explicit Copilot send available', async () => {
  render(<CopilotView />);
  const input = screen.getByPlaceholderText(/Ask anything/);
  fireEvent.change(input, { target: { value: '調查' } });
  await userEvent.click(screen.getByRole('button', { name: 'Send' }));
  expect(api.chat).toHaveBeenCalledWith(expect.objectContaining({ message: '調查' }));
});

it('still commits a comma-delimited rule tag outside composition', () => {
  render(<RuleEditor mode="create" />);
  const input = screen.getByPlaceholderText('windows, lolbin, cloud');
  fireEvent.change(input, { target: { value: 'windows' } });
  fireEvent.keyDown(input, { key: ',' });
  expect(input).toHaveValue('');
  expect(screen.getByRole('button', { name: /windows/ })).toBeInTheDocument();
});
