/**
 * React exposes composition state on nativeEvent. Safari can clear
 * isComposing before the confirming Enter; keyCode 229 covers that ordering.
 * Only use this guard inside custom input action-key handlers.
 */
export function isImeComposing(event: Pick<KeyboardEvent, 'isComposing' | 'keyCode'>): boolean {
  return event.isComposing || event.keyCode === 229;
}
