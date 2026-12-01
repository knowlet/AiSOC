import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parse } from 'postcss';
import { describe, expect, it } from 'vitest';

const css = parse(readFileSync(path.join(process.cwd(), 'src/app/globals.css'), 'utf8'));
const surfaces = ['base', 'raised', 'card', 'hover', 'subtle'] as const;
const foregrounds = ['primary', 'secondary', 'muted', 'subtle'] as const;

function palette(theme: 'dark' | 'light') {
  const tokens = new Map<string, string>();
  css.walkRules((rule) => {
    if (!rule.selectors.includes(`[data-theme="${theme}"]`)) return;
    rule.walkDecls((declaration) => {
      tokens.set(declaration.prop, declaration.value);
    });
  });
  return tokens;
}

function luminance(value: string | undefined) {
  // Fail closed when a token disappears or changes representation. New
  // color formats need an explicit conversion before they can be checked.
  if (!value || !/^#[0-9a-f]{6}$/i.test(value)) {
    throw new Error(`Expected an opaque sRGB theme token, received ${value}`);
  }
  const channels = [1, 3, 5].map((offset) => {
    const component = parseInt(value.slice(offset, offset + 2), 16) / 255;
    return component <= 0.04045 ? component / 12.92 : ((component + 0.055) / 1.055) ** 2.4;
  });
  return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
}

// Check the shipped tokens rather than restating their expected hex values.
// This is a palette contract, not a rendered-page accessibility audit:
// transparent backgrounds, opacity, branding and status colors need their
// own rendered checks wherever those styles are combined.
describe.each(['dark', 'light'] as const)('%s neutral text palette', (theme) => {
  const tokens = palette(theme);
  for (const foreground of foregrounds) {
    it.each(surfaces)(`${foreground} text meets 4.5:1 on the %s surface`, (surface) => {
      const text = luminance(tokens.get(`--fg-${foreground}`));
      const background = luminance(tokens.get(`--surface-${surface}`));
      const ratio = (Math.max(text, background) + 0.05) / (Math.min(text, background) + 0.05);
      expect(ratio, `${theme}: --fg-${foreground} on --surface-${surface}`).toBeGreaterThanOrEqual(4.5);
    });
  }
});
