// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import * as runtime from 'react/jsx-runtime';
import { evaluate } from '@mdx-js/mdx';
import remarkGfm from 'remark-gfm';
import type { ComponentType } from 'react';

import { useMDXComponents } from '@/mdx-components';

/**
 * The CLA page renders the repository's own CLA.md at build time, so the text a contributor reads is byte for byte
 * the file whose SHA-256 the signing service stores with their signature. The version is the agreement's own
 * "Version X.Y" line.
 */
const REPO_ROOT = path.resolve(process.cwd(), '..');

export interface ClaDocument {
  version: string;
  sha256: string;
  Agreement: ComponentType;
}

let cached: Promise<ClaDocument> | null = null;

export function loadCla(): Promise<ClaDocument> {
  cached ??= (async () => {
    const markdown = readFileSync(path.join(REPO_ROOT, 'CLA.md'));
    const version = /^Version (\d+\.\d+)\s*$/m.exec(markdown.toString('utf8'))?.[1];
    if (!version) throw new Error('CLA.md has no "Version X.Y" line');

    // format 'md': CLA.md is plain Markdown, so nothing in it can be taken for JSX or an expression.
    const { default: Agreement } = await evaluate(markdown.toString('utf8'), {
      ...runtime,
      format: 'md',
      remarkPlugins: [remarkGfm],
      // The page's own <h1> titles it, so the agreement's title renders one level down: one <h1> per page.
      useMDXComponents: () => {
        const components = useMDXComponents();
        return { ...components, h1: components.h2 };
      },
    });
    return {
      version,
      sha256: createHash('sha256').update(markdown).digest('hex'),
      Agreement,
    };
  })();
  return cached;
}
