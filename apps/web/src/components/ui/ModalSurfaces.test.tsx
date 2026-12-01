import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { StrictMode } from 'react';
import type { Alert, Connector } from '@/lib/api';

const api = vi.hoisted(() => ({ catalog: vi.fn(), update: vi.fn(), createCase: vi.fn() }));
vi.mock('next/navigation', () => ({
  usePathname: () => '/alerts',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}));
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    connectorsApi: { ...actual.connectorsApi, catalog: api.catalog, update: api.update },
    casesApi: { ...actual.casesApi, create: api.createCase },
  };
});

import { CreateCaseModal } from '@/components/alerts/CreateCaseModal';
import { EditConnectorModal } from '@/components/connectors/EditConnectorModal';
import { CommandPalette } from '@/components/layout/CommandPalette';
import { Modal } from '@/components/ui/Modal';

const alert = { id: 'alert-1', title: 'Synthetic modal fixture', severity: 'high' } as Alert;
const connector: Connector = {
  id: 'connector-1', name: 'Synthetic connector', type: 'okta',
  status: 'active', enabled: true, config: {},
};

beforeEach(() => {
  vi.clearAllMocks();
  api.catalog.mockResolvedValue({ connectors: [] });
  api.update.mockImplementation(() => new Promise(() => {}));
  api.createCase.mockImplementation(() => new Promise(() => {}));
  // cmdk scrolls its selected item; jsdom has no layout/scrolling engine.
  Element.prototype.scrollIntoView = vi.fn();
});

describe('production modal surfaces use the native modal primitive', () => {
  it('opens case promotion as a native dialog and reacts to native dismissal', async () => {
    const onClose = vi.fn();
    render(<CreateCaseModal open onClose={onClose} alert={alert} />);
    const dialog = screen.getByRole('dialog', { name: 'Create or update case from alert' });
    expect(dialog).toBeInstanceOf(HTMLDialogElement);
    expect(dialog).toHaveAttribute('open');
    (dialog as HTMLDialogElement).close();
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
  });

  it('closes the native case dialog when its controlling prop closes', () => {
    const onClose = vi.fn();
    const view = render(<CreateCaseModal open onClose={onClose} alert={alert} />);
    const dialog = screen.getByRole('dialog');
    expect(dialog).toBeInstanceOf(HTMLDialogElement);
    view.rerender(<CreateCaseModal open={false} onClose={onClose} alert={alert} />);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(dialog).not.toHaveAttribute('open');
    expect(onClose).not.toHaveBeenCalled();
  });

  it('keeps the connector editor open while saving', async () => {
    const onClose = vi.fn();
    render(<EditConnectorModal connector={connector} onClose={onClose} />);
    const input = screen.getByLabelText(/Instance name/);
    await userEvent.clear(input);
    await userEvent.type(input, 'Changed connector');
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(api.update).toHaveBeenCalledOnce());
    const dialog = screen.getByRole('dialog', { name: 'Edit Synthetic connector' });
    expect(dialog).toBeInstanceOf(HTMLDialogElement);
    const cancel = new Event('cancel', { cancelable: true });
    fireEvent(dialog, cancel);
    expect(cancel.defaultPrevented).toBe(true);
    expect(dialog).toHaveAttribute('open');
    expect(onClose).not.toHaveBeenCalled();
  });

  it('keeps every case dismissal control disabled while submitting', async () => {
    const onClose = vi.fn();
    render(<CreateCaseModal open onClose={onClose} alert={alert} />);
    await userEvent.click(screen.getByRole('button', { name: 'Create case' }));
    await waitFor(() => expect(api.createCase).toHaveBeenCalledOnce());
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Close' })).toBeDisabled();
    const cancel = new Event('cancel', { cancelable: true });
    fireEvent(screen.getByRole('dialog'), cancel);
    expect(cancel.defaultPrevented).toBe(true);
    expect(onClose).not.toHaveBeenCalled();
  });

  it('opens the command palette as a native dialog with a visible close button', async () => {
    render(<CommandPalette />);
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const dialog = await screen.findByRole('dialog', { name: 'Command palette' });
    expect(dialog).toBeInstanceOf(HTMLDialogElement);
    expect(dialog).toHaveAttribute('open');
    await userEvent.click(screen.getByRole('button', { name: 'Close command palette' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('does not treat StrictMode cleanup as a user dismissal', async () => {
    const onClose = vi.fn();
    render(<StrictMode><CreateCaseModal open onClose={onClose} alert={alert} /></StrictMode>);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.getByRole('dialog')).toBeInstanceOf(HTMLDialogElement);
    expect(screen.getByRole('dialog')).toHaveAttribute('open');
    expect(onClose).not.toHaveBeenCalled();
  });

  it('light dismisses without closedBy support only when both pointer events are outside', async () => {
    const onClose = vi.fn();
    render(<Modal onClose={onClose} aria-label="Fallback fixture"><button>Inside</button></Modal>);
    const dialog = screen.getByRole('dialog');
    vi.spyOn(dialog, 'getBoundingClientRect').mockReturnValue(new DOMRect(100, 100, 200, 200));
    // jsdom has no PointerEvent constructor; React still receives these native
    // pointer event names and coordinates from MouseEvent's shared fields.
    const pointer = (type: string, x: number, y: number) => fireEvent(dialog,
      new MouseEvent(type, { bubbles: true, button: 0, clientX: x, clientY: y }));

    pointer('pointerdown', 150, 150);
    pointer('pointerup', 50, 150);
    expect(dialog).toHaveAttribute('open');
    expect(onClose).not.toHaveBeenCalled();

    pointer('pointerdown', 50, 150);
    pointer('pointerup', 50, 150);
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
    expect(dialog).not.toHaveAttribute('open');
  });

  it.each([
    { dismissible: false, lightDismiss: true },
    { dismissible: true, lightDismiss: false },
  ])('respects the fallback dismissal policy %o', (policy) => {
    const onClose = vi.fn();
    render(<Modal onClose={onClose} aria-label="Fallback fixture" {...policy}><button>Inside</button></Modal>);
    const dialog = screen.getByRole('dialog');
    vi.spyOn(dialog, 'getBoundingClientRect').mockReturnValue(new DOMRect(100, 100, 200, 200));
    for (const type of ['pointerdown', 'pointerup']) {
      fireEvent(dialog, new MouseEvent(type, { bubbles: true, button: 0, clientX: 50, clientY: 150 }));
    }
    expect(dialog).toHaveAttribute('open');
    expect(onClose).not.toHaveBeenCalled();
  });
});
