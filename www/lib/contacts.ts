// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { createHash } from 'node:crypto';

import type { ContactKind, SealedContact } from '@/lib/contact-types';

/**
 * Contact addresses are not in the source tree. The release build passes them as SITE_CONTACT_PSHIELD,
 * SITE_CONTACT_SECURITY, and SITE_CONTACT_PRIVACY, and this module seals each one for components/EmailReveal.tsx,
 * which opens it only when a visitor asks. Server-only: it runs during the static build, never in the browser.
 *
 * The seal is obfuscation, not encryption: the browser holds everything needed to open it. What it buys is that the
 * HTML, the RSC payload, the scripts, and search-index.json contain no address and no known encoding of one (rot13,
 * base64, HTML entities), so a harvester has to run this page's own code and click before it sees anything. Only the
 * part before the @ is sealed. The domain alone identifies no mailbox, and the button shows it.
 *
 * The key is derived from the address rather than drawn at random, so equal inputs still give a byte-identical build.
 */
export function sealContact(kind: ContactKind): SealedContact {
  const address = process.env[`SITE_CONTACT_${kind.toUpperCase()}`]?.trim();
  const at = address?.lastIndexOf('@') ?? -1;
  if (!address || at < 1) return null;
  const plain = Buffer.from(address.slice(0, at), 'utf8');
  const key = createHash('sha256').update(`pshield contact\0${kind}\0${address}`).digest().subarray(0, 16);
  const sealed = Buffer.alloc(plain.length);
  for (let i = 0; i < plain.length; i++) sealed[plain.length - 1 - i] = plain[i] ^ key[i % key.length];
  return { local: sealed.toString('base64url'), key: key.toString('base64url'), domain: address.slice(at + 1) };
}
