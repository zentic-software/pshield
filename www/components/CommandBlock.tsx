// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { ActionIcon, CopyButton, Tooltip } from '@mantine/core';
import { IconCheck, IconCopy } from '@tabler/icons-react';

/**
 * A shell snippet with a copy button. Used on the marketing and download pages,
 * where commands are meant to be copied rather than read.
 */
export function CommandBlock({ command, label }: { command: string; label?: string }) {
  return (
    <div
      style={{
        position: 'relative',
        background: 'var(--surface-code)',
        border: '1px solid var(--border-subtle)',
        borderRadius: 'var(--mantine-radius-md)',
      }}
    >
      {label && (
        <div
          style={{
            padding: '6px 12px',
            borderBottom: '1px solid var(--border-subtle)',
            fontSize: 12,
            color: 'var(--text-dim)',
            fontFamily: 'var(--mantine-font-family-monospace)',
          }}
        >
          {label}
        </div>
      )}

      <pre
        style={{
          margin: 0,
          padding: 'var(--mantine-spacing-md)',
          paddingRight: 48,
          overflowX: 'auto',
          fontFamily: 'var(--mantine-font-family-monospace)',
          fontSize: 'calc(var(--mantine-font-size-sm) * 0.95)',
          lineHeight: 1.7,
        }}
      >
        <code>{command}</code>
      </pre>

      <div style={{ position: 'absolute', top: label ? 38 : 8, right: 8 }}>
        <CopyButton value={command} timeout={1600}>
          {({ copied, copy }) => (
            <Tooltip label={copied ? 'Copied' : 'Copy'} position="left" withArrow>
              <ActionIcon
                variant="subtle"
                color={copied ? 'shield' : 'gray'}
                onClick={copy}
                aria-label="Copy command"
              >
                {copied ? <IconCheck size={16} stroke={1.8} /> : <IconCopy size={16} stroke={1.8} />}
              </ActionIcon>
            </Tooltip>
          )}
        </CopyButton>
      </div>
    </div>
  );
}
