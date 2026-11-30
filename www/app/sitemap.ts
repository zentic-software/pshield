// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { MetadataRoute } from 'next';

import { allPages } from '@/lib/docs';
import { absoluteUrl } from '@/lib/seo';

export const dynamic = 'force-static';

/** Routes outside the docs. A new top-level page goes here too. */
const PAGES = ['/', '/download/', '/cla/', '/cla/privacy/', '/contact/'];

/**
 * Every indexable route, by the same URL as its canonical link (trailing slash included). The docs come from the
 * registry in lib/docs.ts, so a new docs page is listed without a change here.
 *
 * No `lastModified`: the build is reproducible, and a build date would change this file on every run. Crawlers ignore
 * `changeFrequency` and `priority`.
 */
export default function sitemap(): MetadataRoute.Sitemap {
  const docs = allPages().map((p) => `${p.url}/`);
  return [...PAGES, ...docs].map((path) => ({ url: absoluteUrl(path) }));
}
