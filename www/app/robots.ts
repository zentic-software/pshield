// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { MetadataRoute } from 'next';

import { absoluteUrl } from '@/lib/seo';

export const dynamic = 'force-static';

/**
 * /cla/api/ is the signing service on the same origin: its login link starts a GitHub sign-in, which a crawler has no
 * reason to follow.
 */
export default function robots(): MetadataRoute.Robots {
  return {
    rules: { userAgent: '*', allow: '/', disallow: '/cla/api/' },
    sitemap: absoluteUrl('/sitemap.xml'),
  };
}
