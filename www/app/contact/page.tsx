// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { Metadata } from 'next';
import { Anchor, Container, Stack, Text, Title } from '@mantine/core';

import { Email } from '@/components/Email';
import { Link } from '@/components/Link';
import { pageMetadata } from '@/lib/seo';
import { ISSUES_URL, REPO_URL } from '@/lib/site';

export const metadata: Metadata = pageMetadata({
  title: 'Contact',
  description: 'How to reach Zentic Software Inc. about pshield: questions, licensing, security reports, and privacy.',
  path: '/contact/',
});

/**
 * The one place the repository's own files point to for an address, since none of them carries one. Each address is
 * revealed on click (components/Email.tsx).
 */
export default function ContactPage() {
  return (
    <Container size="md" py={{ base: 40, sm: 64 }}>
      <Stack gap="xl">
        <Stack gap="xs">
          <Title order={1}>Contact</Title>
          <Text size="lg" c="dimmed">
            pshield is developed by Zentic Software Inc. Each address below appears when you select it.
          </Text>
        </Stack>

        <Stack gap="xs">
          <Title order={2} fz={22}>
            Questions, commercial licences, and support
          </Title>
          <Text>
            Questions about pshield or its{' '}
            <Anchor component={Link} href="/cla">
              Contributor License Agreement
            </Anchor>
            , a Corporate CLA, and{' '}
            <Anchor component={Link} href="/docs/licensing">
              commercial licences
            </Anchor>
            : <Email kind="pshield" />
          </Text>
          <Text size="sm" c="dimmed">
            Bugs and feature requests go to the{' '}
            <Anchor href={ISSUES_URL} target="_blank" rel="noreferrer noopener">
              issue tracker
            </Anchor>{' '}
            instead.
          </Text>
        </Stack>

        <Stack gap="xs">
          <Title order={2} fz={22}>
            Security vulnerabilities
          </Title>
          <Text>
            Report a vulnerability privately, never in a public issue. The preferred way is{' '}
            <Anchor href={`${REPO_URL}/security/advisories/new`} target="_blank" rel="noreferrer noopener">
              GitHub&apos;s private vulnerability reporting
            </Anchor>
            . Without a GitHub account, email <Email kind="security" />. What to include and what counts as a
            vulnerability are in the{' '}
            <Anchor component={Link} href="/docs/concepts/threat-model">
              threat model
            </Anchor>
            .
          </Text>
        </Stack>

        <Stack gap="xs">
          <Title order={2} fz={22}>
            Privacy
          </Title>
          <Text>
            Requests about the personal information collected when you sign the CLA, as described in the{' '}
            <Anchor component={Link} href="/cla/privacy">
              CLA privacy notice
            </Anchor>
            : <Email kind="privacy" />
          </Text>
        </Stack>
      </Stack>
    </Container>
  );
}
