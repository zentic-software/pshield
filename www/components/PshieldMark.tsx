// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { MARK_PROMPT, MARK_SHIELD, MARK_STROKE, MARK_VIEWBOX } from '@/lib/mark';

/** The pshield mark, sized and stroked like a Tabler icon so it can stand in for one. */
export function PshieldMark({
  size = 24,
  stroke = MARK_STROKE,
  color = 'currentColor',
}: {
  size?: number;
  stroke?: number;
  color?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox={MARK_VIEWBOX}
      fill="none"
      stroke={color}
      strokeWidth={stroke}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={MARK_SHIELD} />
      <path d={MARK_PROMPT} />
    </svg>
  );
}
