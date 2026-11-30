// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useRef } from 'react';
import { Stack, Text, UnstyledButton } from '@mantine/core';

import type { NavItem } from '@/lib/nav-types';

function SidebarLink({ title, url, onNavigate }: { title: string; url: string; onNavigate?: () => void }) {
  const pathname = usePathname();
  // Routes are exported with a trailing slash; compare both forms.
  const active = pathname === url || pathname === `${url}/`;
  const ref = useRef<HTMLAnchorElement>(null);

  // A page low in the list would otherwise load with its link below the fold
  // of the sidebar's own scroll pane (DocsPane). Scrolls the pane only, never
  // the page, and only when the link is out of view.
  useEffect(() => {
    const link = ref.current;
    const pane = link?.closest<HTMLElement>('.docsSidebar .docsPane');
    if (!active || !link || !pane) return;
    const l = link.getBoundingClientRect();
    const p = pane.getBoundingClientRect();
    if (l.top < p.top || l.bottom > p.bottom) {
      pane.scrollTop += l.top - p.top - (p.height - l.height) / 2;
    }
  }, [active]);

  return (
    <UnstyledButton
      component={Link}
      ref={ref}
      href={url}
      onClick={onNavigate}
      style={{
        display: 'block',
        padding: '5px 10px',
        marginLeft: -10,
        borderRadius: 'var(--mantine-radius-sm)',
        fontSize: 'var(--mantine-font-size-sm)',
        lineHeight: 1.45,
        fontWeight: active ? 600 : 450,
        color: active ? 'var(--mantine-color-shield-6)' : 'var(--text-dim)',
        background: active ? 'var(--surface-raised)' : 'transparent',
        borderLeft: active ? '2px solid var(--mantine-color-shield-6)' : '2px solid transparent',
      }}
    >
      {title}
    </UnstyledButton>
  );
}

export function DocsSidebar({ nav, onNavigate }: { nav: NavItem[]; onNavigate?: () => void }) {
  return (
    <Stack gap="lg" component="nav" aria-label="Documentation">
      {nav.map((item, i) =>
        item.kind === 'page' ? (
          <SidebarLink key={item.url} title={item.title} url={item.url} onNavigate={onNavigate} />
        ) : (
          <Stack key={i} gap={2}>
            {item.title && (
              <Text size="xs" fw={700} tt="uppercase" c="dimmed" mb={4} style={{ letterSpacing: '0.04em' }}>
                {item.title}
              </Text>
            )}
            {item.items.map((child) =>
              child.kind === 'page' ? (
                <SidebarLink key={child.url} title={child.title} url={child.url} onNavigate={onNavigate} />
              ) : null,
            )}
          </Stack>
        ),
      )}
    </Stack>
  );
}
