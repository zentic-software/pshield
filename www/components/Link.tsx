// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { forwardRef } from 'react';
import NextLink, { type LinkProps } from 'next/link';

type Props = LinkProps & Omit<React.AnchorHTMLAttributes<HTMLAnchorElement>, keyof LinkProps>;

/**
 * `next/link`, re-exported across a `'use client'` boundary.
 *
 * Mantine components are Client Components, and its polymorphic `component`
 * prop takes a component *reference*. Passing `next/link` straight from a
 * Server Component means handing a plain function across the RSC boundary,
 * which React refuses:
 *
 *   Functions cannot be passed directly to Client Components unless you
 *   explicitly expose it by marking it with "use server".
 *   <... component={function LinkComponent} href=... >
 *
 * The `'use client'` directive here turns every export of this module into a
 * client reference, which *is* serialisable as a prop — so Server Components
 * can write `<Button component={Link} href="…">` again.
 *
 * `forwardRef` matters: Mantine's polymorphic factory forwards a ref to
 * whatever `component` resolves to, and dropping it would break Tooltip,
 * Popover, and Menu anchors.
 *
 * Client Components may keep importing `next/link` directly — the boundary is
 * already on their side. Rendering `<Link>` from a Server Component is also
 * fine; only passing it *as a prop* needs this.
 */
export const Link = forwardRef<HTMLAnchorElement, Props>(function Link(props, ref) {
  return <NextLink ref={ref} {...props} />;
});
