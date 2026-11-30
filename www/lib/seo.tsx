// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { Metadata } from 'next';

import { SITE_NAME, SITE_TITLE, SITE_URL } from '@/lib/site';

/** The preview image app/og.png/route.tsx renders, at the 1200x630 size link previews crop to. */
export const OG_IMAGE = {
  url: '/og.png',
  width: 1200,
  height: 630,
  type: 'image/png',
  alt: SITE_TITLE,
};

/** The title template of app/layout.tsx. Next applies it to `<title>` only, so link previews get it from here. */
export const TITLE_TEMPLATE = `%s · ${SITE_NAME}`;

/** The Open Graph fields every page shares. app/layout.tsx uses them too, for the 404 page. */
export const SHARED_OPEN_GRAPH: NonNullable<Metadata['openGraph']> = {
  type: 'website',
  siteName: SITE_NAME,
  locale: 'en_US',
  images: [OG_IMAGE],
};

interface PageSeo {
  title: string;
  description: string;
  /** The route with its trailing slash (trailingSlash: true), resolved against metadataBase. */
  path: string;
}

/**
 * Metadata for one page: its title and description, plus the canonical URL and the Open Graph fields a link preview
 * reads. Next merges metadata shallowly, so a page that set only `title` would inherit the root layout's `openGraph`
 * whole, and every shared link would preview as the home page. Each page calls this instead.
 *
 * The canonical URL names the public hostname, so the same page reached at another hostname is not indexed as a
 * second page. The home page's title already names the site, so only other pages' preview titles get the template.
 */
export function pageMetadata({ title, description, path }: PageSeo): Metadata {
  const previewTitle = path === '/' ? title : TITLE_TEMPLATE.replace('%s', title);
  return {
    title,
    description,
    alternates: { canonical: path },
    openGraph: { ...SHARED_OPEN_GRAPH, url: path, title: previewTitle, description },
  };
}

/** A schema.org block for search engines. `<` is escaped so no string in the data can close the script element. */
export function JsonLd({ data }: { data: Record<string, unknown> }) {
  const json = JSON.stringify({ '@context': 'https://schema.org', ...data }).replace(/</g, '\\u003c');
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: json }} />;
}

/** Absolute URL of a route, for structured data (which, unlike metadata, is not resolved against metadataBase). */
export function absoluteUrl(path: string): string {
  return `${SITE_URL}${path}`;
}
