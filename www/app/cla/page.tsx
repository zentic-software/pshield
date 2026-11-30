// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { Metadata } from 'next';
import { Anchor, Container, Divider, Stack, Text, Title } from '@mantine/core';

import { ClaSignPanel } from '@/components/ClaSignPanel';
import { Email } from '@/components/Email';
import { Link } from '@/components/Link';
import { loadCla } from '@/lib/cla';
import { sealContact } from '@/lib/contacts';
import { pageMetadata } from '@/lib/seo';

export const metadata: Metadata = pageMetadata({
  title: 'Contributor License Agreement',
  description: 'Read and sign the pshield Contributor License Agreement before contributing on GitHub.',
  path: '/cla/',
});

export default async function ClaPage() {
  const { version, sha256, Agreement } = await loadCla();

  return (
    <Container size="md" py={{ base: 40, sm: 64 }}>
      <Stack gap="xl">
        <Stack gap="xs">
          <Title order={1}>Contributor License Agreement</Title>
          <Text size="lg" c="dimmed">
            Everyone who contributes code to pshield on GitHub signs this agreement once per version. It leaves you the
            copyright in your contribution and gives Zentic Software Inc. a licence to it.
          </Text>
          <Text size="sm" c="dimmed">
            Read the agreement below, then sign at the end of the page. Zentic employees and contractors whose contracts
            already cover their work do not need to sign. Questions go to <Email kind="pshield" />.
          </Text>
        </Stack>

        <article className="prose">
          <Agreement />
        </article>

        <Text size="xs" c="dimmed">
          Version {version}. SHA-256 of this text: <code>{sha256}</code>. The same digest is stored with every signature
          as a record of exactly what was signed.
        </Text>

        <Divider />

        <ClaSignPanel version={version} contact={sealContact('pshield')} />

        <Text size="sm" c="dimmed">
          The information you give here is handled as described in the{' '}
          <Anchor component={Link} href="/cla/privacy">
            CLA privacy notice
          </Anchor>
          .
        </Text>
      </Stack>
    </Container>
  );
}
