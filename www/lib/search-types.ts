// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

/*
 * Shared between `lib/searchIndex.ts` (which builds the index from disk at
 * build time) and the client search modal. A leaf module with no imports, for
 * the same reason as `lib/nav-types.ts`: the client bundle must never pull in
 * `lib/docs.ts` and its `node:fs` imports.
 */

/** Where the export writes the index (app/search-index.json/route.ts) and the search modal fetches it from. */
export const SEARCH_INDEX_URL = '/search-index.json';

/**
 * One searchable section: the text under one heading of one page. The search
 * modal indexes these with MiniSearch, and a hit links straight to the heading.
 */
export interface SearchDoc {
  /** Position in the index. MiniSearch needs a unique id. */
  id: number;
  /** Route plus anchor, e.g. `/docs/guides/npm#the-date-fence`. Bare route for a page's opening text. */
  url: string;
  /** Title of the page the section belongs to. */
  page: string;
  /** Heading text, absent for the page's opening text. */
  heading?: string;
  /** Section body as plain text. The opening section also carries the page description. */
  text: string;
}
