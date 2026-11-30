// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { IconFileCode, IconLock, IconPencil, IconSparkles } from '@tabler/icons-react';

import { Arrow, Drop, Facts, Figure, Lane, Node } from '@/components/Diagram';
import { PshieldMark } from '@/components/PshieldMark';

/**
 * How a sandboxed tool calls a workspace action: the request leaves the
 * sandbox through the run's action socket, and the run's own launcher checks
 * it and runs root's approved copy on the host. Available inside MDX as
 * `<ActionCall />`.
 */
export function ActionCall() {
  return (
    <Figure
      legend={[
        { swatch: 'pshield', text: "pshield's own processes" },
        { swatch: 'secret', text: 'Root-owned, saved at approval' },
      ]}
    >
      <Lane
        step={1}
        name="The tool asks"
        where="Inside the sandbox"
        sandbox
        areas={['a . f', 'x . f', 'b . f']}
        narrow={['a', 'x', 'b', 'f']}
      >
        <Node area="a" icon={<IconSparkles size={18} />} title="claude" mono>
          Runs tools/build-image.sh at its usual path
        </Node>
        <Arrow area="x" label="first line" dir="down" />
        <Node area="b" kind="pshield" icon={<IconFileCode size={18} />} title="pshield actions run" mono>
          The forward line hands the call and its arguments out
        </Node>
        <Facts
          area="f"
          items={[
            { icon: <IconPencil size={15} aria-hidden />, text: 'Script edits stay here' },
            { icon: <IconLock size={15} aria-hidden />, text: 'Granted runs only' },
          ]}
        />
      </Lane>

      <Drop label="action.sock, with the caller's terminal" />

      <Lane
        step={2}
        name="pshield runs it"
        where="On the host, as the user"
        areas={['b y c']}
        narrow={['b', 'y', 'c']}
      >
        <Node area="b" kind="pshield" icon={<PshieldMark size={19} />} title="pshield" mono>
          The run&apos;s own launcher. Checks the grant and root&apos;s approval
        </Node>
        <Arrow area="y" label="runs" dir="right" />
        <Node area="c" kind="secret" icon={<IconFileCode size={18} />} title="Approved copy">
          The script as root approved it, with the user&apos;s access
        </Node>
      </Lane>
    </Figure>
  );
}
