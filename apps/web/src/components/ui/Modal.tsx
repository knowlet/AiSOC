'use client';

import { useLayoutEffect, useRef, type PointerEvent, type ReactNode } from 'react';
import { clsx } from 'clsx';
import styles from './Modal.module.css';

interface ModalProps {
  children: ReactNode;
  onClose: () => void;
  className?: string;
  dismissible?: boolean;
  lightDismiss?: boolean;
  'aria-label'?: string;
  'aria-labelledby'?: string;
  'aria-busy'?: boolean;
}

/** React autoFocus runs before showModal; retain the native attribute too. */
export function setDialogAutofocus(element: HTMLElement | null): void {
  element?.setAttribute('autofocus', '');
}

/** Mount while visible. Native modality owns focus containment and restoration. */
export function Modal({
  children,
  onClose,
  className,
  dismissible = true,
  lightDismiss = true,
  ...accessibleName
}: ModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const closingForUnmount = useRef(false);
  const pressedOutside = useRef(false);

  useLayoutEffect(() => {
    const dialog = dialogRef.current!;
    closingForUnmount.current = false;
    dialog.showModal();
    // Close before React removes the node so the browser can return focus.
    return () => {
      closingForUnmount.current = true;
      if (dialog.open) dialog.close();
    };
  }, []);

  const outside = (event: PointerEvent<HTMLDialogElement>) => {
    const bounds = event.currentTarget.getBoundingClientRect();
    return event.clientX < bounds.left || event.clientX > bounds.right ||
      event.clientY < bounds.top || event.clientY > bounds.bottom;
  };

  return (
    <dialog
      ref={dialogRef}
      {...accessibleName}
      closedby={dismissible ? (lightDismiss ? 'any' : 'closerequest') : 'none'}
      className={clsx(
        'm-auto w-[calc(100%-2rem)] max-h-[calc(100dvh-2rem)] border-0 bg-transparent p-0 text-inherit backdrop:bg-black/60',
        styles.modal,
        className,
      )}
      onCancel={(event) => {
        // Retain the busy guard in browsers without closedby="none".
        if (!dismissible) event.preventDefault();
      }}
      onClose={(event) => {
        // A queued StrictMode cleanup close must not dismiss the reopened modal.
        if (!closingForUnmount.current && !event.currentTarget.open) onClose();
      }}
      onPointerDown={(event) => {
        if ('closedBy' in HTMLDialogElement.prototype) return;
        pressedOutside.current = event.button === 0 && outside(event);
      }}
      onPointerUp={(event) => {
        if ('closedBy' in HTMLDialogElement.prototype) return;
        const shouldClose = pressedOutside.current && outside(event);
        pressedOutside.current = false;
        // Both ends must be outside; selecting text onto the backdrop is safe.
        if (dismissible && lightDismiss && shouldClose) event.currentTarget.close();
      }}
    >
      {children}
    </dialog>
  );
}
