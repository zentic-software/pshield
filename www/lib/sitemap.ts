// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import lastmodJson from '@/content/lastmod.json';
import { allPages, type DocPage } from '@/lib/docs';
import { getRelease } from '@/lib/releases';

/** One indexable page: its path (as its canonical link, trailing slash included) and when its content last changed
 * (UTC, ISO 8601), when known. */
export interface SitemapPage {
  path: string;
  lastModified?: string;
}

/**
 * Pages outside the docs, with the files that hold their text (paths from the repository root). A page is as new as
 * the newest of them. A new top-level page goes here too.
 */
const PAGES: { path: string; files: string[]; release?: boolean }[] = [
  {
    path: '/',
    files: ['www/app/page.tsx', 'www/components/HowItWorks.tsx', 'www/components/ConfigPanel.tsx', 'www/lib/tools.ts'],
  },
  // A new release changes the download page's files and checksums, so its date counts too.
  { path: '/download/', files: ['www/app/download/page.tsx'], release: true },
  { path: '/cla/', files: ['www/app/cla/page.tsx', 'CLA.md'] },
  { path: '/cla/privacy/', files: ['www/app/cla/privacy/page.tsx', 'www/content/legal/cla-privacy.mdx'] },
  { path: '/contact/', files: ['www/app/contact/page.tsx'] },
];

/**
 * When each site source last changed on main, by path: the release process writes it from git history, so the dates
 * follow the commit and the build stays reproducible. A local build has none.
 */
const FILES = (lastmodJson as { files: Record<string, string> }).files;

/** The newest of the files' last changes and the `extra` dates, or undefined when none is known. */
function newest(files: string[], extra: string[] = []): string | undefined {
  const times = [...files.map((f) => FILES[f]), ...extra].filter(Boolean).map((d) => Date.parse(d));
  const valid = times.filter((t) => !Number.isNaN(t));
  return valid.length ? new Date(Math.max(...valid)).toISOString().replace(/\.\d{3}Z$/, 'Z') : undefined;
}

function docPage(page: DocPage): SitemapPage {
  return { path: `${page.url}/`, lastModified: newest([`www/content/docs/${page.id}.mdx`]) };
}

function sitePages(): SitemapPage[] {
  const released = getRelease().released;
  return PAGES.map((p) => ({ path: p.path, lastModified: newest(p.files, p.release ? [released] : []) }));
}

/** Every indexable page, in sitemap.xml's order: the pages outside the docs, then the docs as the registry lists them. */
export function sitemapPages(): SitemapPage[] {
  return [...sitePages(), ...allPages().map(docPage)];
}
