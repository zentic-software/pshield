// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { allPages, getSections } from '@/lib/docs';
import type { SearchDoc } from '@/lib/search-types';

export type { SearchDoc };

/**
 * Builds the search index at build time, one entry per section of every
 * registered page.
 *
 * A static export has no search server, so the index is a static JSON file the
 * browser fetches the first time someone reaches for search, and MiniSearch
 * indexes it in memory. Fetching keeps the full text out of every page's HTML.
 */
export function buildSearchIndex(): SearchDoc[] {
  const docs: SearchDoc[] = [];
  for (const page of allPages()) {
    for (const section of getSections(page.id)) {
      docs.push({
        id: docs.length,
        url: page.url + section.anchor,
        page: page.title,
        heading: section.heading,
        text: section.heading ? section.text : [page.description, section.text].filter(Boolean).join(' '),
      });
    }
  }
  return docs;
}
