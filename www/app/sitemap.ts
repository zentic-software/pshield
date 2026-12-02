// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { MetadataRoute } from 'next';

import { absoluteUrl } from '@/lib/seo';
import { sitemapPages } from '@/lib/sitemap';

export const dynamic = 'force-static';

/**
 * Every indexable route, by the same URL as its canonical link (trailing slash included). The list and the dates
 * come from lib/sitemap.ts.
 *
 * `lastModified` is when the page's content last changed on main (its sources' newest commit), so the build stays
 * reproducible and a footer or layout change does not date every page. A local build has no dates and lists none.
 * Crawlers ignore `changeFrequency` and `priority`.
 */
export default function sitemap(): MetadataRoute.Sitemap {
  return sitemapPages().map((page) => ({
    url: absoluteUrl(page.path),
    ...(page.lastModified ? { lastModified: page.lastModified } : {}),
  }));
}
