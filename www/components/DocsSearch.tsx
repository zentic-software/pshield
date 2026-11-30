// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  ActionIcon,
  Group,
  Highlight,
  Modal,
  ScrollArea,
  Stack,
  Text,
  TextInput,
  UnstyledButton,
} from '@mantine/core';
import { useDisclosure, useHotkeys } from '@mantine/hooks';
import { IconCornerDownLeft, IconFileText, IconHash, IconSearch } from '@tabler/icons-react';
import MiniSearch from 'minisearch';

import { SEARCH_INDEX_URL, type SearchDoc } from '@/lib/search-types';

const MAX_RESULTS = 12;
/** Characters of section text shown around the first match. */
const SNIPPET_LEN = 160;

interface Hit {
  doc: SearchDoc;
  /** Indexed terms the query matched (lowercased, full words), for highlighting. */
  terms: string[];
}

type IndexState =
  | { status: 'idle' | 'loading' | 'error' }
  | { status: 'ready'; engine: MiniSearch<SearchDoc>; docs: SearchDoc[] };

/**
 * Page title outranks heading outranks body. `prefix` makes results appear
 * while a word is still being typed, and `fuzzy: 0.2` allows one typo per five
 * characters (so "enviroment" still finds "environment"). Terms are ANDed: a
 * section has to contain every word, in any order.
 */
const SEARCH_OPTIONS = {
  boost: { page: 3, heading: 2 },
  prefix: true,
  fuzzy: 0.2,
  combineWith: 'AND',
} as const;

function buildEngine(docs: SearchDoc[]): MiniSearch<SearchDoc> {
  const engine = new MiniSearch<SearchDoc>({
    fields: ['page', 'heading', 'text'],
    searchOptions: SEARCH_OPTIONS,
  });
  engine.addAll(docs);
  return engine;
}

/** A window of `text` around the earliest matched term, cut at word boundaries. */
function snippet(text: string, terms: string[]): string {
  const lower = text.toLowerCase();
  const at = Math.min(...terms.map((t) => lower.indexOf(t)).filter((i) => i >= 0), Infinity);
  if (at === Infinity || at < SNIPPET_LEN / 3) {
    return text.length > SNIPPET_LEN ? `${text.slice(0, text.lastIndexOf(' ', SNIPPET_LEN))} …` : text;
  }
  const from = text.indexOf(' ', at - SNIPPET_LEN / 3) + 1;
  const to = text.lastIndexOf(' ', from + SNIPPET_LEN);
  return `… ${text.slice(from, to > from ? to : undefined)}${to > from ? ' …' : ''}`;
}

export function DocsSearch() {
  const [opened, { open, close }] = useDisclosure(false);
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [index, setIndex] = useState<IndexState>({ status: 'idle' });
  const loading = useRef(false);
  const listRef = useRef<HTMLDivElement>(null);
  const router = useRouter();

  // The index is fetched once, on first intent: pointer over or focus on the
  // trigger (so it is usually ready by the time the modal opens), or opening
  // the modal from the keyboard. A failed fetch can be retried by reopening.
  const loadIndex = useCallback(() => {
    if (loading.current) return;
    loading.current = true;
    setIndex({ status: 'loading' });
    fetch(SEARCH_INDEX_URL)
      .then((res) => {
        if (!res.ok) throw new Error(`${res.status}`);
        return res.json() as Promise<SearchDoc[]>;
      })
      .then((docs) => setIndex({ status: 'ready', engine: buildEngine(docs), docs }))
      .catch(() => {
        loading.current = false;
        setIndex({ status: 'error' });
      });
  }, []);

  const openSearch = useCallback(() => {
    loadIndex();
    open();
  }, [loadIndex, open]);

  useHotkeys([
    ['mod+K', openSearch],
    ['/', openSearch],
  ]);

  const results = useMemo<Hit[]>(() => {
    const q = query.trim();
    if (q.length < 2 || index.status !== 'ready') return [];
    let found = index.engine.search(q);
    // Every word in one section is the useful default, but a long query that
    // spans two sections would then find nothing. Fall back to any word.
    if (found.length === 0) found = index.engine.search(q, { combineWith: 'OR' });
    return found.slice(0, MAX_RESULTS).map((r) => ({ doc: index.docs[r.id as number], terms: r.terms }));
  }, [index, query]);

  // Keep the keyboard selection visible as arrow keys move it past the fold.
  useEffect(() => {
    listRef.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  function go(url: string) {
    close();
    setQuery('');
    setActive(0);
    router.push(url);
  }

  function onKeyDown(event: React.KeyboardEvent) {
    if (results.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActive((i) => (i + 1) % results.length);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActive((i) => (i - 1 + results.length) % results.length);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      go(results[active].doc.url);
    }
  }

  const q = query.trim();
  let message: string | null = null;
  if (q.length >= 2 && results.length === 0) {
    if (index.status === 'ready') message = `No sections match “${q}”.`;
    else if (index.status === 'error') message = 'The search index could not be loaded. Close this and try again.';
    else message = 'Loading the search index…';
  }

  return (
    <>
      {/* Wide trigger on desktop, icon-only below the `sm` breakpoint. */}
      <UnstyledButton
        onClick={openSearch}
        onPointerEnter={loadIndex}
        onFocus={loadIndex}
        aria-label="Search documentation"
        visibleFrom="sm"
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          padding: '6px 10px',
          borderRadius: 'var(--mantine-radius-md)',
          border: '1px solid var(--border-subtle)',
          background: 'var(--surface-raised)',
          color: 'var(--text-dim)',
          fontSize: 'var(--mantine-font-size-sm)',
          width: 210,
        }}
      >
        <IconSearch size={15} stroke={1.8} />
        <Text size="sm" c="dimmed" style={{ flex: 1, textAlign: 'left' }}>
          Search docs
        </Text>
      </UnstyledButton>

      <ActionIcon
        onClick={openSearch}
        variant="subtle"
        color="gray"
        size="lg"
        hiddenFrom="sm"
        aria-label="Search documentation"
      >
        <IconSearch size={18} stroke={1.6} />
      </ActionIcon>

      <Modal
        opened={opened}
        onClose={close}
        withCloseButton={false}
        size="lg"
        padding={0}
        aria-label="Search documentation"
      >
        {/* Mantine's modal focus trap focuses the element carrying data-autofocus. */}
        <TextInput
          data-autofocus
          value={query}
          onChange={(event) => {
            setQuery(event.currentTarget.value);
            setActive(0);
          }}
          onKeyDown={onKeyDown}
          placeholder="Search documentation…"
          variant="unstyled"
          size="md"
          leftSection={<IconSearch size={18} stroke={1.8} />}
          // A square slot matching the 52px input. Mantine pads the input's start
          // by this width so the text clears the icon, which is why only the end
          // padding is overridden below (a paddingInline here put the text under it).
          leftSectionWidth={52}
          styles={{
            input: { paddingInlineEnd: 'var(--mantine-spacing-md)', height: 52 },
          }}
        />

        {results.length > 0 && (
          <ScrollArea.Autosize mah={460} style={{ borderTop: '1px solid var(--border-subtle)' }}>
            <Stack gap={2} p="xs" ref={listRef}>
              {results.map((hit, i) => {
                const Icon = hit.doc.heading ? IconHash : IconFileText;
                return (
                  <UnstyledButton
                    key={hit.doc.id}
                    data-index={i}
                    onClick={() => go(hit.doc.url)}
                    onMouseEnter={() => setActive(i)}
                    style={{
                      padding: '10px 12px',
                      borderRadius: 'var(--mantine-radius-sm)',
                      background: i === active ? 'var(--surface-raised)' : 'transparent',
                    }}
                  >
                    <Group gap="sm" wrap="nowrap" align="flex-start">
                      <Icon size={17} stroke={1.6} style={{ flexShrink: 0, opacity: 0.6, marginTop: 2 }} />
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <Group gap={6} wrap="nowrap">
                          <Highlight
                            size="sm"
                            fw={550}
                            truncate
                            highlight={hit.terms}
                            color="shield.1"
                            style={{ minWidth: 0 }}
                          >
                            {hit.doc.heading ?? hit.doc.page}
                          </Highlight>
                          {hit.doc.heading && (
                            <Text size="xs" c="dimmed" truncate style={{ flexShrink: 0, maxWidth: '45%' }}>
                              {hit.doc.page}
                            </Text>
                          )}
                        </Group>
                        <Highlight size="xs" c="dimmed" lineClamp={2} highlight={hit.terms} color="shield.1">
                          {snippet(hit.doc.text, hit.terms)}
                        </Highlight>
                      </div>
                      {i === active && (
                        <IconCornerDownLeft size={15} stroke={1.6} style={{ opacity: 0.5, marginTop: 2 }} />
                      )}
                    </Group>
                  </UnstyledButton>
                );
              })}
            </Stack>
          </ScrollArea.Autosize>
        )}

        {message && (
          <Text size="sm" c="dimmed" p="md" style={{ borderTop: '1px solid var(--border-subtle)' }}>
            {message}
          </Text>
        )}
      </Modal>
    </>
  );
}
