// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import '@mantine/core/styles.css';
import './globals.css';

import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import { ColorSchemeScript, MantineProvider, mantineHtmlProps } from '@mantine/core';

import { SiteFooter } from '@/components/SiteFooter';
import { SiteHeader } from '@/components/SiteHeader';
import { ZENTIC_NAME, ZENTIC_URL } from '@/components/ZenticLogo';
import { SHARED_OPEN_GRAPH, TITLE_TEMPLATE } from '@/lib/seo';
import { SITE_DESCRIPTION, SITE_TITLE, SITE_URL } from '@/lib/site';
import { theme } from '@/lib/theme';

/**
 * Geist and Geist Mono, the site's typefaces. Exposed as CSS
 * variables and consumed by lib/theme.ts rather than set here, so Mantine's
 * own `--mantine-font-family-*` variables carry them and every component picks
 * them up.
 *
 * Note this makes `next build` fetch from fonts.gstatic.com. If the build ever
 * needs to be hermetic, download the woff2 files into `public/fonts/` and swap
 * these two calls for `next/font/local` — same variable names, no other change.
 */
const geist = Geist({
  subsets: ['latin'],
  variable: '--font-geist',
  display: 'swap',
});

const geistMono = Geist_Mono({
  subsets: ['latin'],
  variable: '--font-geist-mono',
  display: 'swap',
});

/**
 * Defaults only. Every page sets its own title, description, canonical URL, and Open Graph fields through
 * lib/seo.tsx. There is no `robots` here: index and follow are the default, and setting them would contradict the
 * noindex Next puts on the 404 page.
 */
export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: SITE_TITLE,
    template: TITLE_TEMPLATE,
  },
  description: SITE_DESCRIPTION,
  openGraph: SHARED_OPEN_GRAPH,
  authors: [{ name: ZENTIC_NAME, url: ZENTIC_URL }],
  creator: ZENTIC_NAME,
  publisher: ZENTIC_NAME,
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" {...mantineHtmlProps} className={`${geist.variable} ${geistMono.variable}`}>
      <head>
        {/* The site ships no dark scheme. forceColorScheme pins light
            regardless of the OS preference or a value left in localStorage. */}
        <ColorSchemeScript forceColorScheme="light" />
        <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
      </head>
      <body>
        <MantineProvider theme={theme} forceColorScheme="light">
          <SiteHeader />
          <main>{children}</main>
          <SiteFooter />
        </MantineProvider>
      </body>
    </html>
  );
}
