// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { ImageResponse } from 'next/og';

import { MARK_PROMPT, MARK_SHIELD, MARK_STROKE, MARK_VIEWBOX_TIGHT } from '@/lib/mark';
import { OG_IMAGE } from '@/lib/seo';

// Rendered once by `next build` into out/og.png, the link-preview image of every page (lib/seo.tsx names it).
export const dynamic = 'force-static';

/**
 * Colours are the site's from app/globals.css and lib/theme.ts (page ground, heading ink, body text, shield.6). The
 * text is set in Geist, the default font of next/og and the site's own typeface. The mark is the pshield mark
 * (lib/mark.ts), cropped like the favicon.
 *
 * A route handler rather than the opengraph-image file convention, for two reasons. The convention's image reaches
 * only pages that set no `openGraph` of their own, and every page sets one. And the export would name it
 * `opengraph-image`, with no extension for a static host to derive a content type from.
 */
export function GET() {
  return new ImageResponse(
    <div
      style={{
        width: OG_IMAGE.width,
        height: OG_IMAGE.height,
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        padding: 88,
        background: '#f7f8fa',
        borderTop: '12px solid #2f54eb',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 20 }}>
        <svg
          width="68"
          height="68"
          viewBox={MARK_VIEWBOX_TIGHT}
          fill="none"
          stroke="#2f54eb"
          strokeWidth={MARK_STROKE}
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d={MARK_SHIELD} />
          <path d={MARK_PROMPT} />
        </svg>
        <div style={{ fontSize: 56, color: '#0b0d12' }}>pshield</div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 28 }}>
        {/* Two set lines rather than wrapped text, so no word is left alone on a third. */}
        <div style={{ display: 'flex', flexDirection: 'column', fontSize: 68, lineHeight: 1.12, color: '#0b0d12' }}>
          <div>A Linux sandbox for</div>
          <div>developer tools and AI agents</div>
        </div>
        <div style={{ fontSize: 34, lineHeight: 1.35, color: '#4a5160', maxWidth: 1000 }}>
          One YAML file per tool lists the hosts, paths, and variables it may use. Nothing else exists inside.
        </div>
      </div>
    </div>,
    { width: OG_IMAGE.width, height: OG_IMAGE.height },
  );
}
