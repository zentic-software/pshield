// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { Metadata } from 'next';
import { Anchor, Container, Stack, Text, Title } from '@mantine/core';

import { Link } from '@/components/Link';
import Notice from '@/content/legal/cla-privacy.mdx';
import { pageMetadata } from '@/lib/seo';

export const metadata: Metadata = pageMetadata({
  title: 'CLA privacy notice',
  description: 'How Zentic Software Inc. handles the personal information collected when you sign the pshield CLA.',
  path: '/cla/privacy/',
});

export default function ClaPrivacyPage() {
  return (
    <Container size="md" py={{ base: 40, sm: 64 }}>
      <Stack gap="xl">
        <Stack gap="xs">
          <Title order={1}>CLA privacy notice</Title>
          <Text size="lg" c="dimmed">
            Personal information collected when you sign the{' '}
            <Anchor component={Link} href="/cla">
              pshield Contributor License Agreement
            </Anchor>
            .
          </Text>
        </Stack>

        <article className="prose">
          <Notice />
        </article>
      </Stack>
    </Container>
  );
}
