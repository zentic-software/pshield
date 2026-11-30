// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { EmailReveal } from '@/components/EmailReveal';
import type { ContactKind } from '@/lib/contact-types';
import { sealContact } from '@/lib/contacts';

/**
 * A contact address, sealed at build time and revealed on click: `<Email kind="security" />` in MDX or a server
 * component. Client components cannot render this one (it reads the build's environment). They take a SealedContact
 * prop from their page and render EmailReveal themselves.
 */
export function Email({ kind }: { kind: ContactKind }) {
  return <EmailReveal sealed={sealContact(kind)} />;
}
