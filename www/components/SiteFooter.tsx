// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { Anchor, Group, Stack, Text } from '@mantine/core';

import { Link } from '@/components/Link';
import { PshieldMark } from '@/components/PshieldMark';
import { ZenticByline } from '@/components/ZenticLogo';
import { getRelease } from '@/lib/releases';
import { REPO_URL } from '@/lib/site';

/**
 * The footer is a single slim row — mark and version on the left, a few
 * links on the right. Deliberately not a four-column sitemap: the site is small
 * enough that the docs sidebar already carries navigation, and a large footer
 * would be the heaviest thing on the page.
 */
export function SiteFooter() {
  const release = getRelease();

  // No top border: space (72px) separates the footer rather than
  // a rule, which keeps the closing card pair as the last visual edge.
  return (
    <footer>
      <div className="section" style={{ paddingTop: 72, paddingBottom: 48 }}>
        {/* One left column on a single 8px rhythm: name, byline, copyright. The
            links align to its top line rather than its vertical centre. */}
        <Group justify="space-between" align="flex-start" gap="16px 32px" wrap="wrap" fz={14}>
          <Stack gap={8}>
            <Group gap={8} wrap="nowrap">
              <PshieldMark size={18} stroke={1.8} color="var(--mantine-color-shield-6)" />
              <Text fz={14} c="dimmed">
                pshield {release.version}
              </Text>
            </Group>
            <ZenticByline height={15} />
            <Text fz={13} c="dimmed">
              © 2026 Zentic Software Inc. All rights reserved.
            </Text>
          </Stack>

          <Group gap="0 24px" wrap="wrap">
            <Anchor component={Link} href="/docs" c="dimmed" fz={14}>
              Documentation
            </Anchor>
            <Anchor component={Link} href="/docs/concepts/threat-model" c="dimmed" fz={14}>
              Threat model
            </Anchor>
            <Anchor component={Link} href="/download" c="dimmed" fz={14}>
              Download
            </Anchor>
            <Anchor component={Link} href="/docs/licensing" c="dimmed" fz={14}>
              Licensing
            </Anchor>
            <Anchor component={Link} href="/contact" c="dimmed" fz={14}>
              Contact
            </Anchor>
            <Anchor href={REPO_URL} target="_blank" rel="noreferrer noopener" c="dimmed" fz={14}>
              Source code
            </Anchor>
          </Group>
        </Group>
      </div>
    </footer>
  );
}
