// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { Alert } from '@mantine/core';
import { IconAlertTriangle, IconInfoCircle, IconShieldCheck } from '@tabler/icons-react';

type CalloutKind = 'note' | 'warning' | 'security';

const STYLES: Record<CalloutKind, { color: string; Icon: typeof IconInfoCircle }> = {
  note: { color: 'blue', Icon: IconInfoCircle },
  warning: { color: 'yellow', Icon: IconAlertTriangle },
  security: { color: 'shield', Icon: IconShieldCheck },
};

/**
 * Available inside MDX as `<Callout>`.
 *
 * `security` is for statements about the trust boundary — the things a reader
 * must not get wrong. Use it sparingly so it keeps meaning something.
 */
export function Callout({
  kind = 'note',
  title,
  children,
}: {
  kind?: CalloutKind;
  title?: string;
  children: React.ReactNode;
}) {
  const { color, Icon } = STYLES[kind];

  return (
    <Alert variant="light" color={color} title={title} icon={<Icon size={18} />} my="lg" radius="md">
      {children}
    </Alert>
  );
}
