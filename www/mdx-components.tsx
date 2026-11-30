// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { createElement, isValidElement, type ReactNode } from 'react';
import Link from 'next/link';
import type { MDXComponents } from 'mdx/types';

import { ActionCall } from '@/components/ActionCall';
import { Architecture } from '@/components/Architecture';
import { Callout } from '@/components/Callout';
import { CommandBlock } from '@/components/CommandBlock';
import { Email } from '@/components/Email';
import { Forwarding } from '@/components/Forwarding';
import { PolicyMerge } from '@/components/PolicyMerge';
import { Terminal } from '@/components/Terminal';
import { slugify } from '@/lib/slug';

/**
 * Required file convention for `@next/mdx` with the App Router — it will not
 * work without it, and the export must be named `useMDXComponents`. Next wires
 * it into the MDX provider, so an imported MDX module picks these up with no
 * `components` prop at the call site.
 *
 * Native elements are deliberately left native and styled by the `.prose` rules
 * in app/globals.css rather than swapped for Mantine components. Mantine's
 * `Text` renders a `<p>`, and MDX regularly puts a fenced code block in a
 * paragraph position — mapping `p` to `Text` produces `<p><pre></p>`, which
 * browsers silently restructure and which breaks the layout.
 */

/** Flattens a heading's children to the text used for its anchor id. */
function textOf(node: ReactNode): string {
  if (node == null || node === false || node === true) return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(textOf).join('');
  if (isValidElement(node)) return textOf((node.props as { children?: ReactNode }).children);
  return '';
}

function heading(level: 2 | 3 | 4) {
  return function Heading({ id, children, ...rest }: React.ComponentPropsWithoutRef<'h2'>) {
    // Derived from the rendered text with the same function lib/docs.ts uses
    // for the TOC, so the anchor and the TOC link always agree. See lib/slug.ts
    // for why rehype-slug is not used.
    const anchor = id ?? slugify(textOf(children));

    return createElement(
      `h${level}`,
      { id: anchor, ...rest },
      children,
      anchor ? (
        <a href={`#${anchor}`} className="headingAnchor" aria-label="Permalink to this section">
          #
        </a>
      ) : null,
    );
  };
}

/** Longest inline code span that is kept on one line. */
const SHORT_CODE = 32;

function cx(...names: (string | undefined)[]): string {
  return names.filter(Boolean).join(' ');
}

const components: MDXComponents = {
  h2: heading(2),
  h3: heading(3),
  h4: heading(4),

  // Internal links go through next/link for client-side navigation; external
  // ones get the usual rel hardening.
  a: ({ href, children, ...rest }) => {
    const target = href ?? '';
    if (target.startsWith('/')) {
      return (
        <Link href={target} {...rest}>
          {children}
        </Link>
      );
    }
    if (target.startsWith('#')) {
      return (
        <a href={target} {...rest}>
          {children}
        </a>
      );
    }
    return (
      <a href={target} target="_blank" rel="noreferrer noopener" {...rest}>
        {children}
      </a>
    );
  },

  // Wide tables scroll inside their own container instead of widening the page.
  // Inline code is a plain string. Fenced blocks arrive from shiki as elements.
  // Short spans never break: `--user` must not split into `--` and `user` at the
  // hyphen. Longer ones (paths, full commands) keep wrapping so they cannot widen
  // the page on a phone. 32 characters of monospace fits a 360px screen.
  code: ({ children, className, ...rest }) => (
    <code
      className={
        typeof children === 'string' && children.length <= SHORT_CODE ? cx(className, 'codeNowrap') : className
      }
      {...rest}
    >
      {children}
    </code>
  ),

  table: ({ children, ...rest }) => (
    <div className="tableWrap">
      <table {...rest}>{children}</table>
    </div>
  ),

  ActionCall,
  Architecture,
  Callout,
  Email,
  CommandBlock,
  Forwarding,
  PolicyMerge,
  Terminal,
};

export function useMDXComponents(): MDXComponents {
  return components;
}
