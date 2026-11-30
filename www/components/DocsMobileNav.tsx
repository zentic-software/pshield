// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { Button, Drawer, Text } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconMenu2 } from '@tabler/icons-react';

import { DocsSidebar } from '@/components/DocsSidebar';
import type { NavItem } from '@/lib/nav-types';

/**
 * Shown only below the `md` breakpoint, where globals.css collapses the docs
 * grid to a single column and hides the sticky sidebar.
 */
export function DocsMobileNav({ nav }: { nav: NavItem[] }) {
  const [opened, { open, close }] = useDisclosure(false);

  return (
    <>
      <Button
        onClick={open}
        variant="default"
        size="sm"
        hiddenFrom="md"
        leftSection={<IconMenu2 size={16} stroke={1.8} />}
        mb="lg"
      >
        Documentation menu
      </Button>

      <Drawer
        opened={opened}
        onClose={close}
        position="left"
        size="xs"
        title={
          <Text fw={600} size="sm">
            Documentation
          </Text>
        }
      >
        <DocsSidebar nav={nav} onNavigate={close} />
      </Drawer>
    </>
  );
}
