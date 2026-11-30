// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { slug as githubSlug } from 'github-slugger';

/**
 * Heading id generation, used in exactly two places:
 *
 *   - `mdx-components.tsx`, when rendering an `<h2>`/`<h3>`/`<h4>`
 *   - `lib/docs.ts`, when extracting the table of contents from the raw file
 *
 * Because both call this one function, a TOC link can never point at an id the
 * page did not emit. That is why `rehype-slug` is not installed: it would own
 * the rendered ids while something else guessed at them for the TOC, and the
 * two would drift.
 *
 * It is deliberately pure — no de-duplicating counter. GithubSlugger's stateful
 * mode would need one instance per page, which does not survive React's render
 * order across a server/client boundary. Duplicate headings within one page
 * would collide; `pnpm`-style repeated headings are not used in this content,
 * and `lib/docs.ts` fails the build if it ever sees a collision.
 */
export function slugify(text: string): string {
  return githubSlug(stripInlineMarkdown(text));
}

/**
 * Reduces heading markup to the text a reader sees, matching what the rendered
 * DOM contains. `## \`include\`` has to slugify to `include`, because that is
 * the text content of the emitted `<h2>`.
 */
export function stripInlineMarkdown(text: string): string {
  return (
    text
      // `code`
      .replace(/`([^`]*)`/g, '$1')
      // [label](href) and ![alt](src)
      .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
      // **bold**, *em*, __bold__, _em_. Underscores only count at word
      // boundaries (CommonMark: intraword `_` is not emphasis), or an identifier
      // like forward_sandbox_to_host collapses to forwardsandboxtohost.
      .replace(/\*\*(.*?)\*\*/g, '$1')
      .replace(/\*(.*?)\*/g, '$1')
      .replace(/(^|[^\p{L}\p{N}_])__(.+?)__(?![\p{L}\p{N}_])/gu, '$1$2')
      .replace(/(^|[^\p{L}\p{N}_])_(.+?)_(?![\p{L}\p{N}_])/gu, '$1$2')
      // Trailing anchor syntax some generators leave behind
      .replace(/\s*\{#[^}]*\}\s*$/, '')
      .trim()
  );
}
