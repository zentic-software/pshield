// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { Anchor, Stack, Text } from '@mantine/core';

export interface TocEntry {
  title: string;
  url: string;
  depth: number;
}

/**
 * Plain anchor list — no scroll spy. The headings carry `scroll-margin-top` in
 * globals.css so an anchor jump clears the sticky header.
 */
export function DocsToc({ entries }: { entries: TocEntry[] }) {
  const shown = entries.filter((entry) => entry.depth >= 2 && entry.depth <= 3);
  if (shown.length === 0) return null;

  return (
    <Stack gap={6} component="nav" aria-label="On this page">
      <Text size="xs" fw={700} tt="uppercase" c="dimmed" style={{ letterSpacing: '0.04em' }}>
        On this page
      </Text>
      {shown.map((entry) => (
        <Anchor
          key={entry.url}
          href={entry.url}
          size="sm"
          c="dimmed"
          underline="never"
          pl={entry.depth === 3 ? 'md' : 0}
          style={{ lineHeight: 1.45 }}
        >
          {entry.title}
        </Anchor>
      ))}
    </Stack>
  );
}
