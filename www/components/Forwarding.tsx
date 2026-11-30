// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { IconArrowsExchange, IconBrowser, IconDatabase, IconServer2, IconTerminal2 } from '@tabler/icons-react';

import { Arrow, Figure, Lane, Node } from '@/components/Diagram';

/** Host on the left, sandbox on the right, the unix socket crossing between them. */
const COLS = 'minmax(0, 1fr) 88px minmax(0, 1fr)';
const HEADS = ['On the host', null, 'In the sandbox'];

/**
 * Both loopback-forwarding directions, one lane each, with the host and the
 * sandbox in the same columns in both, so the reader sees which side listens.
 * Available inside MDX as `<Forwarding />`.
 */
export function Forwarding() {
  return (
    <Figure
      legend={[
        { swatch: 'pshield', text: "pshield's own processes" },
        { swatch: 'sandbox', text: 'Inside the sandbox' },
      ]}
    >
      <Lane
        name="Sandbox listens"
        where="forward_sandbox_to_host: [3000]"
        cols={COLS}
        heads={HEADS}
        areas={['a . .', 'x . .', 'b y c', '. . z', '. . d']}
        narrow={['a', 'x', 'b', 'y', 'c', 'z', 'd']}
      >
        <Node area="a" icon={<IconBrowser size={18} />} title="Browser">
          Opens localhost:3000
        </Node>
        <Arrow area="x" label="TCP :3000" dir="down" />
        <Node area="b" kind="pshield" icon={<IconServer2 size={18} />} title="pshield-service" mono>
          Listens on the host&apos;s 127.0.0.1:3000 while the run lasts
        </Node>
        <Arrow area="y" label="unix socket" dir="right" />
        <Node area="c" kind="pshield" inside icon={<IconArrowsExchange size={18} />} title="pshield-bridge" mono>
          Dials the port named in the request
        </Node>
        <Arrow area="z" label="TCP :3000" dir="down" />
        <Node area="d" inside icon={<IconTerminal2 size={18} />} title="npm run dev" mono>
          Listens on the sandbox&apos;s 127.0.0.1:3000
        </Node>
      </Lane>

      <div className="dgGap" />

      <Lane
        name="Host listens"
        where="forward_host_to_sandbox: [5432]"
        cols={COLS}
        heads={HEADS}
        areas={['. . a', '. . x', 'c y b', 'z . .', 'd . .']}
        narrow={['a', 'x', 'b', 'y', 'c', 'z', 'd']}
      >
        <Node area="a" inside icon={<IconTerminal2 size={18} />} title="npm test" mono>
          Connects to localhost:5432 unchanged
        </Node>
        <Arrow area="x" label="TCP :5432" dir="down" />
        <Node area="b" kind="pshield" inside icon={<IconArrowsExchange size={18} />} title="pshield-bridge" mono>
          Listens on the sandbox&apos;s 127.0.0.1:5432
        </Node>
        <Arrow area="y" label="unix socket" dir="left" />
        <Node area="c" kind="pshield" icon={<IconServer2 size={18} />} title="pshield-service" mono>
          Connects only to ports the policy lists
        </Node>
        <Arrow area="z" label="TCP :5432" dir="down" />
        <Node area="d" icon={<IconDatabase size={18} />} title="PostgreSQL">
          Listens on the host&apos;s 127.0.0.1:5432
        </Node>
      </Lane>
    </Figure>
  );
}
