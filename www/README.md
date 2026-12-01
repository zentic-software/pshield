<!--
SPDX-FileCopyrightText: 2026 Zentic Software Inc.
SPDX-License-Identifier: LicenseRef-Zentic-Proprietary
-->

# pshield website

Marketing pages and documentation for pshield: Next.js 16 (App Router) with `@next/mdx` and Mantine, built as a **static
export** that any static file host can serve. Node 20.9+ is needed here only. Nothing in pshield's own build, tests, or
packages depends on this directory.

## Commands

```bash
make www-preview       # dev server with hot reload on 127.0.0.1:4000 (WWW_PORT, WWW_HOST to change)
make www-build         # static export to www/out
make www-serve         # serve www/out the way a static host will
make www-typecheck     # tsc --noEmit
make www-ci            # clean npm ci that must match the lockfile
make www-clean-cache   # drop .next and out
make www-clean         # drop .next, out, and node_modules
```

The targets run `npm install` only when `package.json` or `package-lock.json` changed. Commit the lockfile when it
changes.

Run `make www-build` before trusting a change: the dev server tolerates things the static export does not. A browser
`ChunkLoadError` on a page that returns 200 means a stale `.next`, so run `make www-clean-cache` and restart.

## Architecture

```
app/
  layout.tsx              root: Mantine provider, theme, header, footer
  page.tsx                landing page
  download/page.tsx       release artifacts and verify steps
  docs/[[...slug]]/       every docs route: sidebar, content, TOC
  globals.css             surface and ink variables, .prose typography, code blocks
components/               all Mantine: DocsSearch, DocsSidebar, Terminal, Link, ...
content/docs/             the MDX pages
content/release.json      release metadata, a placeholder the release process fills in
lib/
  docs.ts                 the content layer: page registry, frontmatter, TOC, nav, validation
  slug.ts                 slugify(), the single source of heading ids
  theme.ts                Mantine theme: the `shield` palette and type scale
  searchIndex.ts          build-time search index (served as /search-index.json)
mdx-components.tsx        maps MDX elements to components
STYLE.md                  the writing style for all site copy
```

There is no docs framework. `lib/docs.ts` holds an explicit registry of every page and builds the sidebar, prev/next
links, TOC, search index, and static params from it. `next build` fails if the registry and `content/docs/` disagree.
Search is a JSON index written at build time and queried in the browser with MiniSearch.

Every route must be enumerable at build time. There is no server: no middleware, server actions, ISR, or image
optimizer. The CLA endpoints under `/cla/api/` are a separate service on the same origin.

## Guidance

- **Read `STYLE.md` before writing copy.** No semicolons, em dashes, or en dashes in site copy. `make lint` checks the
  MDX.
- **Add a page** by writing `content/docs/<section>/<name>.mdx` with double-quoted `title` and `description`
  frontmatter, then registering it in `SECTIONS` in `lib/docs.ts`:
  ```ts
  page('guides/my-page', () => import('@/content/docs/guides/my-page.mdx')),
  ```
  `Callout`, `Terminal`, and `CommandBlock` work in MDX without an import.
- **Use Mantine for all UI.** No Tailwind: its resets break Mantine's styles.
- **Design tokens live only in `lib/theme.ts` and `app/globals.css`.** The site is light only. `public/favicon.svg` and
  `app/og.png/route.tsx` hard-code colours, so update them by hand when the palette changes.
- **Server Components import `Link` from `components/Link.tsx`**, not `next/link`, when passing it as Mantine's
  `component` prop.
- **Name MDX plugins as strings** in `next.config.mjs`. Turbopack cannot take imported plugin functions.
- **Do not use `--legacy-peer-deps`.** An ERESOLVE error means a real conflict, so read it.

## Environment

Contact addresses are never in the source. The build reads them from the environment and the page reveals them on click.
To see them locally, put them in `www/.env.local` (git ignores it):

```bash
SITE_CONTACT_PSHIELD=...
SITE_CONTACT_SECURITY=...
SITE_CONTACT_PRIVACY=...
```

A production build also takes `NEXT_PUBLIC_SITE_URL`, `NEXT_PUBLIC_REPO_URL` (defaults in `lib/site.ts`), and
`NEXT_BUILD_ID` for reproducible output. The committed `content/release.json` has zeroed checksums, and the download
page shows a warning while they are there.
