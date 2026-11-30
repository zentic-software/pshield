// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { notFound } from 'next/navigation';
import type { Metadata } from 'next';
import { Anchor, Divider, Group, Stack, Text, Title } from '@mantine/core';
import { IconArrowLeft, IconArrowRight } from '@tabler/icons-react';

import { Link } from '@/components/Link';
import { DocsMobileNav } from '@/components/DocsMobileNav';
import { DocsPane } from '@/components/DocsPane';
import { DocsToc } from '@/components/DocsToc';
import { docsParams, findPage, getToc, navTree, neighbours, validateRegistry } from '@/lib/docs';
import { JsonLd, absoluteUrl, pageMetadata } from '@/lib/seo';
import { REPO_URL } from '@/lib/site';

interface PageProps {
  params: Promise<{ slug?: string[] }>;
}

/**
 * Required for `output: 'export'` — every docs route has to be enumerable at
 * build time.
 */
export function generateStaticParams() {
  // Runs once per build, before any page renders: fails loudly if the registry
  // in lib/docs.ts and content/docs/ have drifted, or if any page's frontmatter
  // is malformed.
  validateRegistry();
  return docsParams();
}

/** A slug outside generateStaticParams is a 404 rather than an attempted render. */
export const dynamicParams = false;

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { slug } = await params;
  const page = findPage(slug);
  if (!page) return {};
  return pageMetadata({ title: page.title, description: page.description, path: `${page.url}/` });
}

/** Docs, then the page: the breadcrumb a search result can show in place of the URL. */
function breadcrumbJsonLd(title: string, url: string): Record<string, unknown> {
  const trail = [
    { name: 'Docs', url: '/docs' },
    { name: title, url },
  ];
  return {
    '@type': 'BreadcrumbList',
    itemListElement: trail.map((item, i) => ({
      '@type': 'ListItem',
      position: i + 1,
      name: item.name,
      item: absoluteUrl(`${item.url}/`),
    })),
  };
}

export default async function DocsPage({ params }: PageProps) {
  const { slug } = await params;
  const page = findPage(slug);
  if (!page) notFound();

  // The compiled MDX component. Components from mdx-components.tsx are applied
  // by the provider @next/mdx configures, so no `components` prop is needed.
  const { default: Doc } = await page.load();

  const nav = navTree();
  const toc = getToc(page.id);
  const { prev, next } = neighbours(page.url);

  // The sidebar and the grid around these two columns are in ../layout.tsx.
  return (
    <>
      <div className="docsMain">
        {page.slug.length > 0 && <JsonLd data={breadcrumbJsonLd(page.title, page.url)} />}
        <DocsMobileNav nav={nav} />

        <article>
          <Stack gap="xs" mb="xl">
            <Title order={1}>{page.title}</Title>
            <Text size="lg" c="dimmed">
              {page.description}
            </Text>
          </Stack>

          <div className="prose">
            <Doc />
          </div>
        </article>

        <Divider my="xl" />

        <Group justify="space-between" align="flex-start" gap="md" wrap="wrap">
          {prev ? (
            <Anchor component={Link} href={prev.url} underline="never" style={{ maxWidth: '45%' }}>
              <Group gap={6} wrap="nowrap">
                <IconArrowLeft size={15} stroke={1.8} />
                <div>
                  <Text size="xs" c="dimmed">
                    Previous
                  </Text>
                  <Text size="sm" fw={550}>
                    {prev.title}
                  </Text>
                </div>
              </Group>
            </Anchor>
          ) : (
            <span />
          )}

          {next ? (
            <Anchor
              component={Link}
              href={next.url}
              underline="never"
              style={{ maxWidth: '45%', textAlign: 'right' }}
            >
              <Group gap={6} wrap="nowrap" justify="flex-end">
                <div>
                  <Text size="xs" c="dimmed">
                    Next
                  </Text>
                  <Text size="sm" fw={550}>
                    {next.title}
                  </Text>
                </div>
                <IconArrowRight size={15} stroke={1.8} />
              </Group>
            </Anchor>
          ) : (
            <span />
          )}
        </Group>

        <Text size="xs" c="dimmed" mt="xl">
          <Anchor href={`${REPO_URL}/edit/main/www/content/docs/${page.id}.mdx`} c="dimmed">
            Edit this page
          </Anchor>{' '}
          · Code examples on this page are in the public domain under{' '}
          <Anchor href="https://creativecommons.org/publicdomain/zero/1.0/" c="dimmed">
            CC0 1.0
          </Anchor>
          .
        </Text>
      </div>

      <DocsPane className="docsToc">
        <DocsToc entries={toc} />
      </DocsPane>
    </>
  );
}
