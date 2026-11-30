// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import {
  IconArrowsExchange,
  IconFileCode,
  IconFileSettings,
  IconLockOff,
  IconNotes,
  IconPackage,
  IconServer2,
  IconVariable,
  IconWifiOff,
  IconWorld,
} from '@tabler/icons-react';

import { Arrow, Facts, Figure, Lane, LaneNote, Node, Plus, Row } from '@/components/Diagram';
import { PshieldMark } from '@/components/PshieldMark';

const STACK = (areas: string[]) => ({ cols: 'minmax(0, 1fr)', areas, narrow: areas });

/**
 * The home page's "How it works" figure: the docs' Architecture figure laid out
 * for the full section width, the three stages side by side and flowing left
 * to right. The lanes carry no step numbers, because the numbered step cards
 * sit right below. Its host and variables come from the .pshield/config.yaml shown above
 * it on the page (PROJECT_CONFIG in app/page.tsx), so keep the two in step.
 */
export function HowItWorks() {
  return (
    <Figure
      flush
      animate
      legend={[
        { swatch: 'pshield', text: "pshield's own processes" },
        { swatch: 'sandbox', text: 'The sandbox. Its only exit is the unix socket' },
      ]}
    >
      <Row>
        <Lane name="Merge" where="At every launch" {...STACK(['a', 'p', 'b', 'x', 'c'])}>
          <Node area="a" icon={<IconFileSettings size={18} />} title="Tool profile">
            Ships with pshield, one per tool
          </Node>
          <Plus area="p" />
          <Node area="b" icon={<IconFileCode size={18} />} title=".pshield/config.yaml" mono>
            The file above, from your project&apos;s repo
          </Node>
          <Arrow area="x" label="read by" dir="down" />
          <Node area="c" kind="pshield" icon={<PshieldMark size={19} />} title="pshield" mono>
            Merges them into one policy and builds the sandbox
          </Node>
        </Lane>

        <Arrow label="starts bwrap" dir="right" />

        <Lane name="Sandbox" where="Built by bubblewrap*" sandbox {...STACK(['a', 'x', 'b', 'f'])}>
          <Node area="a" icon={<IconPackage size={18} />} title="npm, pip, or your agent">
            Install scripts and child processes included
          </Node>
          <Arrow area="x" label="HTTP_PROXY" dir="down" />
          <Node area="b" kind="pshield" icon={<IconArrowsExchange size={18} />} title="pshield-bridge" mono>
            The tool&apos;s only way out. Tags each request with the run&apos;s token
          </Node>
          <Facts
            area="f"
            items={[
              { icon: <IconLockOff size={15} aria-hidden />, text: 'No ~/.ssh, no ~/.aws' },
              { icon: <IconVariable size={15} aria-hidden />, text: 'Only APP_* variables' },
              { icon: <IconWifiOff size={15} aria-hidden />, text: 'No network route' },
            ]}
          />
        </Lane>
        <LaneNote>*On Linux. An alternate backend for macOS is under development.</LaneNote>

        <Arrow label="unix socket" dir="right" />

        <Lane name="Enforce" where="On every connection" {...STACK(['a', 'x', 'b', 'f'])}>
          <Node area="a" kind="pshield" icon={<IconServer2 size={18} />} title="pshield-service" mono>
            Checks every connection against the policy
          </Node>
          <Arrow area="x" label="if allowed" dir="down" />
          <Node area="b" icon={<IconWorld size={18} />} title="api.staging.internal" mono>
            Plus the registries the tool profile names
          </Node>
          <Facts area="f" items={[{ icon: <IconNotes size={15} aria-hidden />, text: 'Every decision logged' }]} />
        </Lane>
      </Row>
    </Figure>
  );
}
