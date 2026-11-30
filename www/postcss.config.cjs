// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

// Mantine's required PostCSS setup. The breakpoint variables are consumed by the
// `smaller-than` / `larger-than` mixins from postcss-preset-mantine.
//
// There is deliberately no Tailwind here: Tailwind's preflight overrides Mantine
// component styles (the well-known "transparent Button" symptom), and the docs
// chrome is built from Mantine rather than fumadocs-ui. See www/README.md.
module.exports = {
  plugins: {
    'postcss-preset-mantine': {},
    'postcss-simple-vars': {
      variables: {
        'mantine-breakpoint-xs': '36em',
        'mantine-breakpoint-sm': '48em',
        'mantine-breakpoint-md': '62em',
        'mantine-breakpoint-lg': '75em',
        'mantine-breakpoint-xl': '88em',
      },
    },
  },
};
