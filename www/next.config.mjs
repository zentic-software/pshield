// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import createMDX from '@next/mdx';

/**
 * Next 16. The version floor is set by Mantine, not by anything here: Mantine 9
 * calls React's `useEffectEvent`, and Next vendors its own React for the App
 * Router (the copy in node_modules is bypassed). Next 15.5's vendored React is a
 * 19.2.0-canary that predates that API — see www/README.md.
 *
 * Static export. `next build` writes a self-contained tree to `out/`, which
 * is served as static files.
 *
 * `trailingSlash` makes every route a directory with an `index.html` inside it
 * (`/docs/install/` -> `out/docs/install/index.html`). The static host resolves
 * that without per-route rewrite rules. The CLA endpoints under /cla/api/ are
 * not part of this export: a separate signing service answers them on the
 * same origin.
 *
 * @type {import('next').NextConfig}
 */
const nextConfig = {
  output: 'export',
  trailingSlash: true,
  reactStrictMode: true,
  // Next picks a random build ID by default, so two builds of the same tree differ in every page. NEXT_BUILD_ID passes
  // a deterministic one instead, which keeps builds reproducible and means _next/static/<build ID>/ never holds
  // different content under the same name. Unset (null) keeps Next's default.
  generateBuildId: async () => process.env.NEXT_BUILD_ID || null,
  // `.mdx` has to be a recognised page extension for @next/mdx to process the
  // files, even though none of them are routes — the docs route imports them.
  pageExtensions: ['ts', 'tsx', 'mdx'],
  // next/image's optimizer needs a server; a static export has none.
  images: { unoptimized: true },

  // Dev-only, and specifically for running behind pshield's loopback
  // forwarding: pshield-service listens on the host's 127.0.0.1:4000 and relays
  // into the sandbox, so HMR requests reach the dev server with a 127.0.0.1
  // origin while the browser address bar says localhost. Next 16 blocks
  // cross-origin dev resources by default. Both names are this machine.
  // Ignored by `next build`, so it does not reach the static export.
  allowedDevOrigins: ['127.0.0.1', 'localhost'],
};

/**
 * Plugins are named by STRING, not imported and passed as functions.
 *
 * Next 16 defaults to Turbopack, which runs the MDX pipeline in Rust: "remark
 * and rehype plugins without serializable options cannot be used yet with
 * Turbopack, because JavaScript functions can't be passed to Rust." Strings
 * work under both bundlers, so this config is portable to `--webpack` too.
 *
 * That constraint is also why there is no custom plugin here. Heading IDs and
 * the table of contents both come from `lib/slug.ts` instead — one pure
 * function used by `mdx-components.tsx` when rendering a heading and by
 * `lib/docs.ts` when extracting the TOC, so the anchor and the link can never
 * disagree. `rehype-slug` is deliberately absent for that reason.
 */
const withMDX = createMDX({
  options: {
    // remark-frontmatter parses the YAML block so it is not rendered as body
    // content. The values are read separately from disk by lib/docs.ts, which
    // needs them for the sidebar and search index anyway — so there is no
    // remark-mdx-frontmatter and no per-file export to keep in sync.
    remarkPlugins: ['remark-frontmatter', 'remark-gfm'],
    rehypePlugins: [
      [
        '@shikijs/rehype',
        {
          // The site is light only (see app/layout.tsx), so one theme, whose
          // colours shiki emits as inline styles.
          theme: 'github-light',
        },
      ],
    ],
  },
});

export default withMDX(nextConfig);
