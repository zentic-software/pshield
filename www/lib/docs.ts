// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import fs from 'node:fs';
import path from 'node:path';
import { load as parseYaml } from 'js-yaml';
import type { MDXProps } from 'mdx/types';

import type { NavItem } from '@/lib/nav-types';
import { slugify, stripInlineMarkdown } from '@/lib/slug';

const CONTENT_DIR = path.join(process.cwd(), 'content', 'docs');

/* -------------------------------------------------------------------------- */
/* The one place to register a page                                           */
/* -------------------------------------------------------------------------- */

/**
 * A documentation page: its id (the path under content/docs, without `.mdx`)
 * and a loader for the compiled MDX module.
 *
 * The loaders are STATIC imports on purpose. Next's MDX guide shows a dynamic
 * `await import(\`@/content/${slug}.mdx\`)`, which works for a flat directory
 * but relies on the bundler building a recursive context for nested paths like
 * `concepts/profiles`. That resolves differently between webpack and Turbopack,
 * and a failure shows up as a build-time module-not-found with no useful
 * pointer. An explicit map is a few more lines and cannot surprise anyone.
 *
 * `validateRegistry()` below fails the build if this list and the files on disk
 * disagree in either direction, so a forgotten entry is a clear error rather
 * than a silently missing page.
 */
interface PageEntry {
  id: string;
  load: () => Promise<MDXModule>;
}

/**
 * `@types/mdx` declares `*.mdx` modules as exporting a default
 * `(props: MDXProps) => JSX.Element`. Typing the loader against `MDXProps`
 * keeps that assignable while still allowing `<Doc />` with no props — every
 * member of `MDXProps` is optional.
 */
export interface MDXModule {
  default: React.ComponentType<MDXProps>;
}

function page(id: string, load: () => Promise<MDXModule>): PageEntry {
  return { id, load };
}

interface Section {
  /** Sidebar group heading. Omitted for the top-level pages. */
  title?: string;
  pages: PageEntry[];
}

/**
 * Ordering, grouping, and module loading in one list — add a page here and the
 * sidebar, prev/next links, TOC, search index, and static params all follow.
 */
const SECTIONS: Section[] = [
  {
    pages: [
      page('index', () => import('@/content/docs/index.mdx')),
      page('install', () => import('@/content/docs/install.mdx')),
      page('quickstart', () => import('@/content/docs/quickstart.mdx')),
    ],
  },
  {
    title: 'Concepts',
    pages: [
      page('concepts/workspaces', () => import('@/content/docs/concepts/workspaces.mdx')),
      page('concepts/profiles', () => import('@/content/docs/concepts/profiles.mdx')),
      page('concepts/architecture', () => import('@/content/docs/concepts/architecture.mdx')),
      page('concepts/default-deny', () => import('@/content/docs/concepts/default-deny.mdx')),
      page('concepts/threat-model', () => import('@/content/docs/concepts/threat-model.mdx')),
    ],
  },
  {
    title: 'Guides',
    pages: [
      page('guides/npm', () => import('@/content/docs/guides/npm.mdx')),
      page('guides/debug-mode', () => import('@/content/docs/guides/debug-mode.mdx')),
      page('guides/adding-a-tool', () => import('@/content/docs/guides/adding-a-tool.mdx')),
      page('guides/installs', () => import('@/content/docs/guides/installs.mdx')),
      page('guides/port-forwarding', () => import('@/content/docs/guides/port-forwarding.mdx')),
      page('guides/shell-tools', () => import('@/content/docs/guides/shell-tools.mdx')),
      page('guides/gui-apps', () => import('@/content/docs/guides/gui-apps.mdx')),
      page('guides/hooks', () => import('@/content/docs/guides/hooks.mdx')),
      page('guides/actions', () => import('@/content/docs/guides/actions.mdx')),
    ],
  },
  {
    title: 'Reference',
    pages: [
      page('reference/workspace-config', () => import('@/content/docs/reference/workspace-config.mdx')),
      page('reference/profile-schema', () => import('@/content/docs/reference/profile-schema.mdx')),
      page('reference/config-yaml', () => import('@/content/docs/reference/config-yaml.mdx')),
      page('reference/cli', () => import('@/content/docs/reference/cli.mdx')),
      page('reference/logging', () => import('@/content/docs/reference/logging.mdx')),
    ],
  },
  {
    title: 'Licensing',
    pages: [page('licensing', () => import('@/content/docs/licensing.mdx'))],
  },
];

/* -------------------------------------------------------------------------- */
/* Derived views                                                              */
/* -------------------------------------------------------------------------- */

export interface DocPage {
  id: string;
  /** Route, e.g. `/docs/guides/npm`. The index page is `/docs`. */
  url: string;
  /** Value for the `[[...slug]]` param. Empty for the index page. */
  slug: string[];
  title: string;
  description: string;
  load: () => Promise<MDXModule>;
}

export interface TocEntry {
  title: string;
  url: string;
  depth: number;
}

export type { NavItem };

function idToSlug(id: string): string[] {
  return id === 'index' ? [] : id.split('/');
}

function idToUrl(id: string): string {
  return id === 'index' ? '/docs' : `/docs/${id}`;
}

/* -------------------------------------------------------------------------- */
/* Reading the files                                                          */
/* -------------------------------------------------------------------------- */

/**
 * A run of page text under one heading, for the search index. The text before
 * the first heading is a section too, with no heading and an empty anchor.
 */
export interface DocSection {
  /** Heading text as rendered, or `undefined` for the page's opening text. */
  heading?: string;
  /** `#anchor` of the heading, or `''` for the opening text. */
  anchor: string;
  /** Plain text: markdown syntax and JSX tags removed, code samples kept. */
  text: string;
}

interface ParsedFile {
  frontmatter: { title?: string; description?: string };
  headings: TocEntry[];
  sections: DocSection[];
}

// `next build` reads every page at least twice (generateMetadata, then the
// page). Caching keeps that to one read each per process.
const fileCache = new Map<string, ParsedFile>();

function readFile(id: string): ParsedFile {
  const cached = fileCache.get(id);
  if (cached) return cached;

  const file = path.join(CONTENT_DIR, `${id}.mdx`);
  let raw: string;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch {
    throw new Error(
      `content: ${id}.mdx is registered in lib/docs.ts but missing from content/docs/. ` +
        `Create it, or remove the entry.`,
    );
  }

  const parsed: ParsedFile = {
    frontmatter: parseFrontmatter(raw, id),
    ...parseBody(raw, id),
  };
  fileCache.set(id, parsed);
  return parsed;
}

function parseFrontmatter(raw: string, id: string): { title?: string; description?: string } {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(raw);
  if (!match) {
    throw new Error(`content: ${id}.mdx has no YAML frontmatter block (expected title and description)`);
  }

  let data: unknown;
  try {
    data = parseYaml(match[1]);
  } catch (error) {
    // The usual cause is an unquoted value containing ": " — see www/STYLE.md,
    // which requires both frontmatter values to be double-quoted.
    throw new Error(`content: ${id}.mdx frontmatter is not valid YAML: ${(error as Error).message}`);
  }

  if (typeof data !== 'object' || data === null) {
    throw new Error(`content: ${id}.mdx frontmatter did not parse to a mapping`);
  }

  const { title, description } = data as Record<string, unknown>;
  if (typeof title !== 'string' || !title) {
    throw new Error(`content: ${id}.mdx frontmatter is missing a string "title"`);
  }
  if (typeof description !== 'string' || !description) {
    throw new Error(`content: ${id}.mdx frontmatter is missing a string "description"`);
  }
  return { title, description };
}

/**
 * Pulls `##`–`####` headings out of the raw MDX for the TOC, and splits the
 * body into one section per heading for the search index. One pass does both,
 * so a search hit's anchor is always one the TOC (and the page) has.
 *
 * Fenced blocks are never read as headings, which matters a lot here: this
 * documentation is full of YAML and shell samples whose comment lines start
 * with `#`. Their contents still go into the section text, because commands
 * and field names (`journalctl`, `forward_sandbox_to_host`) are what people search for.
 */
function parseBody(raw: string, id: string): { headings: TocEntry[]; sections: DocSection[] } {
  const body = raw.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/, '');
  const out: TocEntry[] = [];
  const sections: DocSection[] = [];
  const seen = new Set<string>();

  let current: { heading?: string; anchor: string; lines: string[] } = { anchor: '', lines: [] };
  const flush = () => {
    const text = toPlainText(current.lines.join('\n'));
    if (current.heading || text) sections.push({ heading: current.heading, anchor: current.anchor, text });
  };

  let fence: string | null = null;

  for (const line of body.split(/\r?\n/)) {
    const fenceMatch = /^\s*(`{3,}|~{3,})/.exec(line);
    if (fenceMatch) {
      const marker = fenceMatch[1][0].repeat(3);
      if (fence === null) fence = marker;
      else if (fence === marker) fence = null;
      continue;
    }
    if (fence !== null) {
      current.lines.push(line);
      continue;
    }

    const heading = /^(#{2,4})\s+(.+?)\s*#*\s*$/.exec(line);
    if (!heading) {
      current.lines.push(line);
      continue;
    }

    const depth = heading[1].length;
    const title = stripInlineMarkdown(heading[2]);
    if (!title) continue;

    const anchor = slugify(heading[2]);
    if (seen.has(anchor)) {
      throw new Error(
        `content: ${id}.mdx has two headings that slugify to "#${anchor}" ("${title}"). ` +
          `slugify() is intentionally stateless, so rename one of them.`,
      );
    }
    seen.add(anchor);

    out.push({ title, url: `#${anchor}`, depth });
    flush();
    current = { heading: title, anchor: `#${anchor}`, lines: [] };
  }
  flush();

  return { headings: out, sections };
}

/**
 * Reduces MDX body text to what a reader sees, for searching and for result
 * excerpts. Approximate by design: it only has to be good enough to match
 * words and to read as a snippet, not to round-trip.
 */
function toPlainText(mdx: string): string {
  return (
    mdx
      // import/export lines at the top level of the MDX module
      .replace(/^(import|export)\s.*$/gm, '')
      // <Email /> is revealed on click and never indexed (lib/contacts.ts): the text keeps a placeholder
      .replace(/<Email\b[^>]*\/>/g, 'email address')
      // <Callout title="X"> keeps its title; every other JSX tag disappears
      .replace(/<[A-Z][\w.]*\b[^>]*\btitle="([^"]*)"[^>]*>/g, '$1. ')
      .replace(/<\/?[A-Za-z][\w.]*\b[^>]*\/?>/g, ' ')
      // table rules, then cell separators
      .replace(/^\s*\|?[\s:|-]+\|[\s:|-]*$/gm, '')
      .replace(/\|/g, ' ')
      // list markers, block quotes
      .replace(/^\s*(?:[-*+]|\d+\.|>)\s+/gm, '')
      .split('\n')
      .map(stripInlineMarkdown)
      .join(' ')
      .replace(/\s+/g, ' ')
      .trim()
  );
}

/* -------------------------------------------------------------------------- */
/* Public API                                                                 */
/* -------------------------------------------------------------------------- */

export function allPages(): DocPage[] {
  return SECTIONS.flatMap((section) =>
    section.pages.map((entry) => {
      const { frontmatter } = readFile(entry.id);
      return {
        id: entry.id,
        url: idToUrl(entry.id),
        slug: idToSlug(entry.id),
        title: frontmatter.title ?? entry.id,
        description: frontmatter.description ?? '',
        load: entry.load,
      };
    }),
  );
}

export function findPage(slug: string[] | undefined): DocPage | undefined {
  const id = !slug || slug.length === 0 ? 'index' : slug.join('/');
  return allPages().find((p) => p.id === id);
}

export function getToc(id: string): TocEntry[] {
  return readFile(id).headings;
}

export function getSections(id: string): DocSection[] {
  return readFile(id).sections;
}

/** Params for `generateStaticParams` on the `[[...slug]]` route. */
export function docsParams(): { slug: string[] }[] {
  return allPages().map((p) => ({ slug: p.slug }));
}

/** Sidebar tree. One group per section, so links within a section sit close together, titled or not. */
export function navTree(): NavItem[] {
  const pages = allPages();
  const byId = new Map(pages.map((p) => [p.id, p]));

  return SECTIONS.map<NavItem>((section) => {
    const items = section.pages.flatMap<NavItem>((entry) => {
      const p = byId.get(entry.id);
      return p ? [{ kind: 'page', title: p.title, url: p.url }] : [];
    });
    return { kind: 'group', title: section.title, items };
  });
}

export function neighbours(url: string): { prev?: DocPage; next?: DocPage } {
  const pages = allPages();
  const i = pages.findIndex((p) => p.url === url);
  if (i === -1) return {};
  return { prev: pages[i - 1], next: pages[i + 1] };
}

/* -------------------------------------------------------------------------- */
/* Build-time validation                                                      */
/* -------------------------------------------------------------------------- */

function walkMdx(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...walkMdx(path.join(dir, entry.name), rel));
    else if (entry.name.endsWith('.mdx')) out.push(rel.replace(/\.mdx$/, ''));
  }
  return out;
}

/**
 * Fails the build when the registry and the filesystem disagree. Called once
 * from the docs route, so it runs during `next build` for every page.
 *
 * This is the safety net that makes the explicit loader map acceptable: adding
 * an `.mdx` file without registering it is an error naming the file, not a page
 * that silently never appears.
 */
export function validateRegistry(): void {
  const registered = new Set(SECTIONS.flatMap((s) => s.pages.map((p) => p.id)));
  const onDisk = new Set(walkMdx(CONTENT_DIR));

  const unregistered = [...onDisk].filter((id) => !registered.has(id)).sort();
  const missing = [...registered].filter((id) => !onDisk.has(id)).sort();

  const problems: string[] = [];
  if (unregistered.length) {
    problems.push(
      `not registered in lib/docs.ts (they will not appear on the site): ${unregistered.join(', ')}`,
    );
  }
  if (missing.length) {
    problems.push(`registered in lib/docs.ts but absent from content/docs/: ${missing.join(', ')}`);
  }
  if (problems.length) {
    throw new Error(`content: ${problems.join('; ')}`);
  }

  // Surfaces frontmatter and heading-collision errors for every page up front,
  // rather than only for the page being rendered.
  for (const id of registered) readFile(id);
}
