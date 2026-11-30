// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

/**
 * Types shared by lib/contacts.ts (server, build time) and components/EmailReveal.tsx (browser). Kept apart from
 * lib/contacts.ts, which imports node:crypto, so the client bundle never pulls it in.
 */

/** The site's contact addresses, each set at build time by a SITE_CONTACT_<KIND> variable. */
export type ContactKind = 'pshield' | 'security' | 'privacy';

/**
 * An address as it is shipped to the browser. The part before the @ is XORed with `key`, byte-reversed, and
 * base64url-encoded, so no page, script, or search index holds an address or a common encoding of one. The domain is
 * plain: the button shows it beside a blurred placeholder. Null when the build had no address for it (a local build).
 */
export type SealedContact = { local: string; key: string; domain: string } | null;
