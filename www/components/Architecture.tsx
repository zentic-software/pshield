// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import {
  IconArrowsExchange,
  IconFolderOpen,
  IconKey,
  IconNotes,
  IconPackage,
  IconServer2,
  IconTerminal2,
  IconVariable,
  IconWifiOff,
  IconWorld,
} from '@tabler/icons-react';

import { Arrow, Drop, Facts, Figure, Lane, Node } from '@/components/Diagram';
import { PshieldMark } from '@/components/PshieldMark';

/**
 * The pshield architecture as one figure: the three stages (Merge, Sandbox,
 * Enforce) as lanes, top to bottom. The path a connection takes runs down the
 * main column, and what each step produces branches off to the side.
 * Available inside MDX as `<Architecture />`.
 */
export function Architecture() {
  return (
    <Figure
      legend={[
        { swatch: 'pshield', text: "pshield's own processes" },
        { swatch: 'sandbox', text: 'The sandbox. Its only exit is the unix socket' },
      ]}
    >
      <Lane
        step={1}
        name="Merge"
        where="Host, as the user"
        areas={['a . .', 'x . .', 'b y c']}
        narrow={['a', 'x', 'b', 'y', 'c']}
      >
        <Node area="a" icon={<IconTerminal2 size={18} />} title="npm install" mono>
          Typed in an interactive shell
        </Node>
        <Arrow area="x" label="alias" dir="down" />
        {/* The site logo, as in the header. */}
        <Node area="b" kind="pshield" icon={<PshieldMark size={19} />} title="pshield" mono>
          Merges the configuration files into one policy
        </Node>
        <Arrow area="y" label="writes" dir="right" />
        <Node area="c" kind="secret" icon={<IconKey size={18} />} title="Run files">
          Token, lease, and allow list. Never mounted in a sandbox
        </Node>
      </Lane>

      <Drop label="pshield starts bwrap" />

      <Lane
        step={2}
        name="Sandbox"
        where="Built by bubblewrap"
        sandbox
        areas={['a . f', 'x . f', 'b . f']}
        narrow={['a', 'x', 'b', 'f']}
      >
        <Node area="a" icon={<IconPackage size={18} />} title="npm and its children">
          Install scripts included
        </Node>
        <Arrow area="x" label="HTTP_PROXY" dir="down" />
        <Node area="b" kind="pshield" icon={<IconArrowsExchange size={18} />} title="pshield-bridge" mono>
          The tool&apos;s proxy. Adds the run&apos;s secret token
        </Node>
        <Facts
          area="f"
          items={[
            { icon: <IconFolderOpen size={15} aria-hidden />, text: 'Only listed paths' },
            { icon: <IconVariable size={15} aria-hidden />, text: 'Only allowed variables' },
            { icon: <IconWifiOff size={15} aria-hidden />, text: 'No network route' },
          ]}
        />
      </Lane>

      <Drop label="bridge to proxy.sock, a unix socket" />

      <Lane
        step={3}
        name="Enforce"
        where="Host, as a systemd user service"
        areas={['b y c', 'x . .', 'a . .']}
        narrow={['b b', 'x y', 'a c']}
        narrowCols="minmax(0, 1fr) minmax(0, 1fr)"
      >
        <Node area="a" icon={<IconNotes size={18} />} title="systemd journal">
          One ALLOWED or BLOCKED line per connection
        </Node>
        <Arrow area="x" label="logs" dir="down" />
        <Node area="b" kind="pshield" icon={<IconServer2 size={18} />} title="pshield-service" mono>
          Checks the token and the allow list, then connects
        </Node>
        <Arrow area="y" label="if allowed" dir="right" />
        <Node area="c" icon={<IconWorld size={18} />} title="Allowed hosts">
          Such as registry.npmjs.org
        </Node>
      </Lane>
    </Figure>
  );
}
