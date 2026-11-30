// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

/**
 * Shared between `lib/docs.ts` (which builds the tree, server-side) and the
 * client sidebar components that render it.
 *
 * It lives in its own module with no imports on purpose: `lib/docs.ts` pulls in
 * `node:fs`, and a client component importing a type from it would rely on the
 * bundler erasing the import. Keeping the type in a leaf file removes the
 * question entirely.
 */
export type NavItem =
  | { kind: 'page'; title: string; url: string }
  | { kind: 'group'; title?: string; items: NavItem[] };
