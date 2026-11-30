// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { Link } from '@/components/Link';
import { Button, Container, Group, Stack, Text, Title } from '@mantine/core';

export default function NotFound() {
  return (
    <Container size="sm" py={96}>
      <Stack gap="md">
        <Text ff="var(--mantine-font-family-monospace)" c="shield.6" fw={700}>
          404
        </Text>
        <Title order={1}>No page at this address</Title>
        <Text c="dimmed">
          The documentation is reorganised from time to time. Search is usually faster than guessing, so press{' '}
          <kbd>Ctrl+K</kbd> or start from the overview.
        </Text>
        <Group mt="sm">
          <Button component={Link} href="/docs">
            Documentation
          </Button>
          <Button component={Link} href="/" variant="default">
            Home
          </Button>
        </Group>
      </Stack>
    </Container>
  );
}
