// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ActionIcon, Anchor, Burger, Drawer, Group, Stack, Text, Tooltip } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconBrandGit } from '@tabler/icons-react';

import { DocsSearch } from '@/components/DocsSearch';
import { PshieldMark } from '@/components/PshieldMark';
import { REPO_URL } from '@/lib/site';

const NAV = [
  { href: '/docs', label: 'Documentation' },
  { href: '/download', label: 'Download' },
];

export function SiteHeader() {
  const [opened, { toggle, close }] = useDisclosure(false);
  const pathname = usePathname();

  const isActive = (href: string) => pathname === href || pathname.startsWith(`${href}/`);

  return (
    <header
      style={{
        position: 'sticky',
        top: 0,
        zIndex: 200,
        height: 'var(--site-header-h)',
        borderBottom: '1px solid var(--border-subtle)',
        backdropFilter: 'blur(8px)',
        // --header-bg is defined in globals.css alongside the other surfaces.
        background: 'var(--header-bg)',
      }}
    >
      <Group
        h="100%"
        px="md"
        justify="space-between"
        wrap="nowrap"
        style={{ maxWidth: 'var(--content-max)', margin: '0 auto' }}
      >
        <Group gap="xl" wrap="nowrap">
          <Anchor component={Link} href="/" underline="never" c="inherit">
            <Group gap={8} wrap="nowrap">
              <PshieldMark size={21} color="var(--mantine-color-shield-6)" />
              <Text fw={700} size="md" ff="var(--mantine-font-family-monospace)">
                pshield
              </Text>
            </Group>
          </Anchor>

          <Group gap="lg" wrap="nowrap" visibleFrom="sm">
            {NAV.map((item) => (
              <Anchor
                key={item.href}
                component={Link}
                href={item.href}
                size="sm"
                underline="never"
                c={isActive(item.href) ? 'shield.6' : 'dimmed'}
                fw={isActive(item.href) ? 600 : 500}
              >
                {item.label}
              </Anchor>
            ))}
          </Group>
        </Group>

        <Group gap="xs" wrap="nowrap">
          <DocsSearch />

          <Tooltip label="Source repository" position="bottom">
            <ActionIcon
              component="a"
              href={REPO_URL}
              target="_blank"
              rel="noreferrer noopener"
              variant="subtle"
              color="gray"
              size="lg"
              aria-label="Source repository"
            >
              <IconBrandGit size={18} stroke={1.6} />
            </ActionIcon>
          </Tooltip>

          <Burger opened={opened} onClick={toggle} size="sm" hiddenFrom="sm" aria-label="Open navigation" />
        </Group>
      </Group>

      <Drawer
        opened={opened}
        onClose={close}
        position="right"
        size="xs"
        title={
          <Text fw={700} ff="var(--mantine-font-family-monospace)">
            pshield
          </Text>
        }
        hiddenFrom="sm"
      >
        <Stack gap="md">
          {NAV.map((item) => (
            <Anchor
              key={item.href}
              component={Link}
              href={item.href}
              onClick={close}
              underline="never"
              c={isActive(item.href) ? 'shield.6' : 'inherit'}
              fw={isActive(item.href) ? 600 : 500}
            >
              {item.label}
            </Anchor>
          ))}
          <Anchor href={REPO_URL} target="_blank" rel="noreferrer noopener" underline="never" c="inherit">
            Source repository
          </Anchor>
        </Stack>
      </Drawer>
    </header>
  );
}
