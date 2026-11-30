<!--
SPDX-FileCopyrightText: 2026 Zentic Software Inc.
SPDX-License-Identifier: LicenseRef-Zentic-Proprietary
-->

# pshield website

Marketing pages and documentation for pshield. Next.js App Router with `@next/mdx`, a small local content layer, and
Mantine for every piece of UI, emitted as a **static export** that any static file host can serve.

Node is a dev-time dependency of this directory only. Nothing here is needed to build, test, or run pshield, and no
`www-*` target is wired into `all`, `build`, `test`, or `dist`.

## Running it

```bash
make www-preview       # dev server with hot reload on :4000   <- the usual one
make www-build         # static export to www/out
make www-serve         # serve www/out the way a static host will
make www-typecheck     # tsc --noEmit
make www-ci            # clean install that must match the lockfile, see below
make www-clean-cache   # drop .next and out, keep node_modules
make www-clean         # drop .next, out, node_modules
```

`WWW_PORT=3001 make www-preview` to move the port (it binds `127.0.0.1`; `WWW_HOST` changes that). Requires Node 20.9+;
the targets fail with an explanation rather than `npm: command not found`.

### Dependency installs are skipped when nothing changed

Installation hangs off a stamp file, `node_modules/.make-stamp`, whose prerequisites are `package.json` and
`package-lock.json`. When neither has moved since the last install, `make www-preview` runs **no npm at all** and goes
straight to the dev server.

The targets use `npm install`, not `npm ci`. `ci` deletes `node_modules` and rebuilds the tree from scratch on every
invocation, which is slow for something that runs ahead of every preview, and it refuses to run at all when
`package.json` and `package-lock.json` disagree — exactly what a dependency bump produces. `install` is incremental,
near-free when the tree is already in sync, and refreshes the lockfile when `package.json` moves. **Commit the lockfile
when it changes.**

The stamp is touched _after_ the install, so it ends up newer than the lockfile npm just wrote. A `git pull` that brings
a newer lockfile therefore does trigger a reinstall, while an unchanged tree does not.

`make www-ci` runs `npm ci` instead. It deletes `node_modules`, installs exactly what `package-lock.json` records, and
fails if `package.json` and the lockfile disagree. The stamp goes with `node_modules`, so the next `make www-preview`
runs one `npm install` to restore it.

`make www-clean` removes `node_modules` and the stamp with it, forcing a full reinstall next time.

Run `make www-build` before trusting anything about layout. The dev server tolerates things the static export does not —
chiefly a route that cannot be enumerated at build time.

### A browser `ChunkLoadError` usually means a stale `.next`

```
Uncaught ChunkLoadError: Failed to load chunk /_next/static/chunks/node_modules_%40mantine_core_…_.js
```

`.next` is not versioned by bundler, so webpack and Turbopack artifacts can accumulate side by side after a bundler or
Next upgrade. The RSC client then resolves a client component's chunk through a manifest that disagrees with what was
actually emitted.

The giveaway is that the page itself returns **200** — server rendering is fine, and only hydration fails. Fix it with
`make www-clean-cache` and restart. Do that after any change to the bundler, the Next major, or the MDX pipeline.

If it survives a clean `.next`, the next two suspects are both one command. `cd www && npx next dev --webpack` rules
Turbopack in or out. Running the dev server outside the sandbox with `command make www-preview` rules out pshield's
loopback relay, which is worth checking because a dev page load opens far more concurrent connections than a single page
request does.

### Why Next 16 is the floor

Mantine sets it, not Next. `@mantine/core` and `@mantine/hooks` 9.x call React's `useEffectEvent`, and Mantine's own 8→9
migration guide states the requirement outright: _"Mantine 9.x requires React 19.2 or later."_

The subtlety is that **Next vendors its own React for the App Router** — `next/dist/compiled/react` — and that copy
wins, so whatever `react` version sits in `node_modules` is bypassed during rendering. Next 15 vendors a React 19.2
canary without `useEffectEvent`. The symptom is `TypeError: (0, react.useEffectEvent) is not a function` thrown from
`useHotkeys` during SSR, with a newer `react` sitting unused in `node_modules`.

So Mantine 9 cannot run on any Next 15 release. The alternative was pinning Mantine to 8.x, which Mantine's guide also
sanctions; Next 16 was chosen instead to keep both libraries current.

### Peer dependencies are checked strictly

There is no `.npmrc` and no `legacy-peer-deps`. If `npm install` fails with ERESOLVE, read the conflict rather than
reaching for the flag: with nothing in the tree declaring exotic peers, a conflict probably means something is wrong.

### Server Components and Mantine's `component` prop

Mantine's components are Client Components, and its polymorphic `component` prop takes a component _reference_. Passing
`next/link` straight from a Server Component hands a plain function across the RSC boundary, which React rejects with
_"Functions cannot be passed directly to Client Components"_.

`components/Link.tsx` re-exports `next/link` behind a `'use client'` boundary and a `forwardRef`, which makes it a
client _reference_ — valid as a prop. Server Components import `Link` from there; Client Components may keep importing
`next/link` directly, since the boundary is already on their side. Rendering `<Link>` from a Server Component is also
fine — only passing it as a prop needs the wrapper.

## Design

Light only, blue, monospace-forward. Tokens live in two files and nowhere else:

- **`lib/theme.ts`**: palette, type, radii, weights.
- **`app/globals.css`**: surface, border, and ink variables, plus the shadows.

| Token              | Value                                                      |
| ------------------ | ---------------------------------------------------------- |
| Primary / deeper   | `#2F54EB` / `#2445C7` (`shield.6` / `shield.7`)            |
| Tints              | `#EEF2FF`, `#D6DEFF` (`shield.0/1`, and `--tint-bg`)       |
| Ink / body / muted | `#0B0D12` / `#4A5160` / `#98A1B3`                          |
| Borders / surfaces | `#E4E7EC` / `#FFFFFF`, `#F7F8FA`                           |
| Accent             | `#FFA07A`, the only warm hue                               |
| Type               | Geist + Geist Mono, 600 headings                           |
| Radii              | 6 / 8 / 12 / 14 / 20 as `xs`…`xl`; buttons 14, cards 20    |
| Brand shadow       | `0 8px 20px -8px rgba(47,84,235,0.6)` on primary CTAs only |

Three decisions worth knowing:

**The neutrals are installed over Mantine's own `gray` key**, not added as a new palette. Mantine derives `withBorder`
borders, `c="dimmed"`, and `variant="default"` buttons from `gray`, so overriding it lands every stock component on the
site's values with no per-component work.

**The site is light only.** There is no dark scheme and no toggle. `app/layout.tsx` passes `forceColorScheme="light"` to
both `ColorSchemeScript` and `MantineProvider`, which ignores the OS preference and any scheme a visitor's browser
saved. Do not add `data-mantine-color-scheme='dark'` rules.

**The terminal transcript is monochrome plus salmon.** `#FFFFFF` marks what happened, `#98A1B3` annotates it, and
`#FFA07A` marks everything refused, with no green and no red anywhere. That leaves the refusals as the only colour on
the panel, which is the point of it.

### Outside the token files

`public/favicon.svg` and `app/og.png/route.tsx` hard-code `shield.6` and the neutrals, because neither can read the
theme. `public/favicon.svg` is a copy of the pshield mark, whose shapes live in `lib/mark.ts` and render through
`components/PshieldMark.tsx`. Update both by hand when the palette or the header mark changes.

`next/font/google` makes `next build` fetch from `fonts.gstatic.com`. If the build needs to be hermetic, download the
woff2 files into `public/fonts/` and swap the two `next/font/google` calls in `app/layout.tsx` for `next/font/local`,
with the same CSS variable names and no other change.

## Why this stack

### No docs framework, and no Tailwind

Anything that ships its own docs UI is unusable here. `fumadocs-ui`, Nextra, Docusaurus and Starlight are all Tailwind-
or theme-driven, and Tailwind's preflight resets override Mantine's component styles — the well-known symptom is
transparent `Button`s whose background only appears on hover, which Mantine's own FAQ answers with "disable preflight".
Running both would mean either fighting that or shipping a landing page and docs that look like different products.

A headless content library would supply only MDX compilation, a page tree, TOC extraction, and heading data, because all
the chrome is Mantine. Each one also couples the site to its own Next version range. So the content layer is local:

| Job                             | Handled by                                    |
| ------------------------------- | --------------------------------------------- |
| MDX compilation                 | `@next/mdx`, configured in `next.config.mjs`  |
| Frontmatter, ordering, grouping | `lib/docs.ts` (`fs` + `js-yaml`)              |
| Page tree, prev/next            | `lib/docs.ts` → `lib/nav-types.ts`            |
| TOC and heading anchors         | `lib/slug.ts`, one pure function used by both |
| Search index                    | `lib/searchIndex.ts`                          |
| Highlighting                    | `@shikijs/rehype`, `github-light` theme       |

Nothing in the tree now dictates a Next version except Next itself.

### Plugins are named by string

Next 16 defaults to Turbopack, which runs the MDX pipeline in Rust, and _"remark and rehype plugins without serializable
options cannot be used yet with Turbopack, because JavaScript functions can't be passed to Rust."_ `next.config.mjs`
therefore names plugins as strings (`'remark-gfm'`, `['@shikijs/rehype', { theme: 'github-light' }]`) rather than
importing them. Strings work under `--webpack` too, so the config is portable.

That constraint is also why there is no custom remark plugin, and why `rehype-slug` is absent. Heading ids and the TOC
both come from `slugify()` in `lib/slug.ts` — called by `mdx-components.tsx` when rendering a heading and by
`lib/docs.ts` when extracting the TOC — so an anchor and the link to it cannot disagree.

### The loader map is explicit on purpose

`lib/docs.ts` lists every page with a static `() => import('@/content/docs/….mdx')`. Next's MDX guide shows a dynamic
``await import(`@/content/${slug}.mdx`)``, which is fine for a flat directory but depends on the bundler building a
recursive context for nested ids like `concepts/profiles` — and that resolves differently between webpack and Turbopack,
surfacing as a module-not-found with no useful pointer.

`validateRegistry()` runs from `generateStaticParams`, so `next build` fails with a message naming the file if the
registry and `content/docs/` ever disagree in either direction. That is what makes the explicit map safe: a forgotten
entry is an error, not a page that silently never appears. It also parses every page's frontmatter up front, so a
malformed YAML block names its own file instead of failing wherever it happens to render.

### Search is built at build time, filtered in the browser

A static export has no search server. During `next build`, `lib/docs.ts` splits every registered page into one section
per `##`-`####` heading (the same pass that builds the TOC, so a hit's anchor always exists), and
`app/search-index.json/route.ts` writes them, as plain text with code samples kept, to `out/search-index.json`.
`components/DocsSearch.tsx` fetches that file on first intent (pointer over the trigger, or opening the modal) and
indexes it in the browser with [MiniSearch](https://github.com/lucaong/minisearch): full text, words in any order,
prefix matching while typing, typo tolerance, page title > heading > body ranking. Each hit links to its heading.

The index is not in any page's HTML. Types the client needs live in `lib/search-types.ts`, never `lib/searchIndex.ts`,
which imports `node:fs` through `lib/docs.ts`.

### Email addresses are revealed on click

No file in the repository holds a contact address. The release build passes them as `SITE_CONTACT_PSHIELD`,
`SITE_CONTACT_SECURITY`, and `SITE_CONTACT_PRIVACY`, and `lib/contacts.ts` seals each one during the build. A page
writes `<Email kind="security" />` (MDX or a server component), which ships only the sealed form and opens it in the
click handler of `components/EmailReveal.tsx`. The HTML, scripts, and search index therefore hold no address and no
common encoding of one. A local build without the variables shows a note in place of the button.

To see the addresses in `make www-preview` or `make www-build`, put the variables in `www/.env.local`, which Next loads
and git ignores:

```bash
SITE_CONTACT_PSHIELD=...
SITE_CONTACT_SECURITY=...
SITE_CONTACT_PRIVACY=...
```

### MDX maps to native elements, not Mantine components

`mdx-components.tsx` leaves `p`, `ul`, `code`, and the rest native, styled by `.prose`. Mapping `p` to Mantine's `Text`
renders a `<p>`, and MDX routinely places a fenced code block in a paragraph position — the result is `<p><pre></p>`,
which browsers silently restructure and which breaks the layout. Only `a` (next/link routing), `table` (horizontal
scroll container), and `h2`–`h4` (anchor links) are overridden.

### Static export specifics

`output: 'export'` with `trailingSlash: true`, so every route becomes a directory containing `index.html`
(`/docs/install/` → `out/docs/install/index.html`). A static host resolves that without per-route rewrite rules.

Consequences to keep in mind:

- `generateStaticParams()` in `app/docs/[[...slug]]/page.tsx` is required — every route must be enumerable at build
  time.
- Route handlers only render static files. `app/og.png/route.tsx` and `app/search-index.json/route.ts` set
  `dynamic = 'force-static'`, so `next build` writes `out/og.png` and `out/search-index.json` once. There is no Next
  middleware, no server action, and no ISR.
- The CLA endpoints (`/cla/api/*`) are a separate signing service on the same origin. `app/cla/` is a static page that
  calls them.
- `images: { unoptimized: true }` — the `next/image` optimizer needs a server.
- `app/not-found.tsx` becomes `out/404.html`, which the host serves for missing paths.

## Layout

```
app/
  layout.tsx              root: Mantine provider, theme, header, footer
  page.tsx                landing page
  download/page.tsx       release artifacts and verify steps
  docs/[[...slug]]/       every docs route; owns the sidebar/content/TOC grid
  globals.css             docs grid, .prose typography, code blocks, terminal panel
components/               all Mantine; DocsSearch, DocsSidebar, Terminal, Link, …
content/docs/             the MDX; ordering and grouping live in lib/docs.ts
content/release.json      release metadata; a placeholder the release process fills in (see below)
lib/
  docs.ts                 the content layer: registry, frontmatter, TOC, nav, validation
  slug.ts                 slugify() — the single source of heading ids
  nav-types.ts            NavItem, in a leaf module so no fs import reaches the client
  theme.ts                Mantine theme: the `shield` palette, type scale
  searchIndex.ts          build-time search index (served as /search-index.json)
  releases.ts             typed reader for content/release.json
mdx-components.tsx        useMDXComponents — required file convention for @next/mdx
STYLE.md                  the writing style these pages follow — read before editing content
```

## Adding a page

1. Write `content/docs/<section>/<name>.mdx` with `title` and `description` frontmatter (both double-quoted — see
   `STYLE.md`).
2. Register it in the `SECTIONS` list in `lib/docs.ts`, in the position you want it:

```ts
page('guides/my-page', () => import('@/content/docs/guides/my-page.mdx')),
```

The sidebar, prev/next links, TOC, search index, and static params all follow from that one line. Forget it and the
build fails naming the file, so there is no silent-missing-page failure mode.

Read `STYLE.md` first — the pages share a deliberate register and a one-off page in a different voice is obvious.

`Callout`, `Terminal`, and `CommandBlock` are available in MDX without importing them.

## Production builds

`make www-build` writes the static export to `out/`. Besides the contact addresses above, three environment variables
change what it contains:

| Variable               | Sets                                                                          | Default                     |
| ---------------------- | ----------------------------------------------------------------------------- | --------------------------- |
| `NEXT_PUBLIC_SITE_URL` | The origin in canonical links, the sitemap, and link-preview metadata         | `SITE_URL` in `lib/site.ts` |
| `NEXT_PUBLIC_REPO_URL` | The repository, releases, and issues links                                    | `REPO_URL` in `lib/site.ts` |
| `NEXT_BUILD_ID`        | Next's build ID. A deterministic value keeps two builds of one tree identical | Next's random ID            |

`content/release.json` is a placeholder that the release process fills in with the real version, date, and checksums.
The placeholder keeps a local build hermetic and offline. It carries **zeroed checksums**, and the download page shows a
visible warning while they are there, so a page built from it is easy to spot.
