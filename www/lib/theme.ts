// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { createTheme, type MantineColorsTuple } from '@mantine/core';

/**
 * The site's design tokens. `shield` is the brand colour: components reference
 * `c="shield.6"` and `var(--mantine-color-shield-6)` throughout.
 */

/**
 * Brand blue. Index 6 is the primary (#2F54EB) and 7 the deeper icon blue
 * (#2445C7); 0 and 1 are the two tints, used for pale panels.
 */
const shield: MantineColorsTuple = [
  '#EEF2FF',
  '#D6DEFF',
  '#AEBDFD',
  '#839AFA',
  '#5E7CF5',
  '#4364F0',
  '#2F54EB',
  '#2445C7',
  '#1C379F',
  '#142878',
];

/**
 * The site's neutrals, installed over Mantine's own `gray` rather than added
 * as a new key. Mantine derives light-mode defaults from `gray` (`withBorder`
 * borders, `c="dimmed"`, `variant="default"` buttons), so overriding it makes
 * every stock component land on these values with no per-component work.
 *
 * Surfaces 0-2, borders 3-4, muted text 5, body text 7, dark surface 8, ink 9.
 */
const gray: MantineColorsTuple = [
  '#F7F8FA',
  '#F3F4F7',
  '#EEF0F3',
  '#E4E7EC',
  '#D3D8E0',
  '#98A1B3',
  '#6B7489',
  '#4A5160',
  '#343B4A',
  '#0B0D12',
];

/**
 * Salmon accent. Index 3 is #FFA07A and index 4 the #FF8A80 used for error
 * surfaces. It is the site's only warm hue: it carries "blocked" in the
 * terminal transcripts, which use no red and no green at all.
 */
const accent: MantineColorsTuple = [
  '#FFF3EE',
  '#FFE4D9',
  '#FFC9B4',
  '#FFA07A',
  '#FF8A80',
  '#F97362',
  '#E85A4A',
  '#C94539',
  '#A3352B',
  '#7D261E',
];

export const theme = createTheme({
  colors: { shield, accent, gray },
  primaryColor: 'shield',
  // 6 is the primary on light surfaces. The site is light only.
  primaryShade: 6,

  // Geist and Geist Mono, loaded by next/font in app/layout.tsx and exposed as
  // CSS variables. The site is monospace-forward: Geist Mono sets version
  // badges, step numbers, inline code, and the terminal.
  fontFamily: 'var(--font-geist), ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
  fontFamilyMonospace: 'var(--font-geist-mono), ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace',

  headings: {
    // 600 for every heading.
    fontWeight: '600',
    sizes: {
      h1: { fontSize: 'calc(2.25rem * var(--mantine-scale))', lineHeight: '1.15' },
      h2: { fontSize: 'calc(1.5rem * var(--mantine-scale))', lineHeight: '1.25' },
      h3: { fontSize: 'calc(1.175rem * var(--mantine-scale))', lineHeight: '1.35' },
    },
  },

  /**
   * The site's rounding, mapped onto Mantine's scale names: 6px inline code,
   * 12px icon tiles, 14px buttons, 20px cards and the terminal panel. Much
   * rounder than Mantine's stock 2/4/8/16/32.
   */
  radius: {
    xs: '6px',
    sm: '8px',
    md: '12px',
    lg: '14px',
    xl: '20px',
  },
  defaultRadius: 'lg',

  cursorType: 'pointer',

  components: {
    Anchor: { defaultProps: { underline: 'hover' } },
    // Explicit so the root always carries `data-variant="filled"` — Mantine
    // omits the attribute when the prop is unset, and the button-motion rules
    // in globals.css key off it.
    Button: { defaultProps: { variant: 'filled' } },
    // Cards are 20px: the top of the scale, not the middle.
    Card: { defaultProps: { radius: 'xl' } },
  },
});
