// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { useEffect, useRef, useState, type MouseEvent } from 'react';
import { Anchor, Tooltip, UnstyledButton } from '@mantine/core';

import type { SealedContact } from '@/lib/contact-types';

function fromBase64url(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

/** Undoes lib/contacts.ts's sealContact for the part before the @: base64url, reverse the bytes, XOR with the key. */
function open({ local, key }: NonNullable<SealedContact>): string {
  const sealed = fromBase64url(local);
  const k = fromBase64url(key);
  const plain = new Uint8Array(sealed.length);
  for (let i = 0; i < sealed.length; i++) plain[i] = sealed[sealed.length - 1 - i] ^ k[i % k.length];
  return new TextDecoder().decode(plain);
}

/**
 * Bullets, not letters: the visible text then never forms an address, not even a decoy one, for a harvester that
 * strips the markup. More than any name needs: the mask's width, not its content, decides how much shows.
 */
const PLACEHOLDER = '•'.repeat(64);

/** The mask's width before it is measured: an average letter is about 0.55em in the site's text faces. */
const ESTIMATE_EM = 0.55;

/**
 * The width of the hidden name in `el`'s font, in em, so the mask is exactly as wide as the address that replaces it.
 * The name is opened only into a canvas measurement and dropped: it never reaches the page.
 */
function measureName(sealed: NonNullable<SealedContact>, el: HTMLElement): number {
  const style = getComputedStyle(el);
  const ctx = document.createElement('canvas').getContext('2d');
  const size = parseFloat(style.fontSize);
  if (!ctx || !size) return 0;
  ctx.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
  if ('letterSpacing' in ctx) ctx.letterSpacing = style.letterSpacing === 'normal' ? '0px' : style.letterSpacing;
  return ctx.measureText(open(sealed)).width / size;
}

/**
 * An email address behind a button: a blurred placeholder as wide as the hidden name, then the real "@domain". Until
 * a visitor activates it, the page holds only the sealed form (see lib/contacts.ts). The name is opened once after
 * load into a canvas measurement that sizes the placeholder, so the reveal moves nothing, and otherwise only in the
 * click handler. It then becomes an ordinary mailto link and takes focus, so keyboard and screen-reader users land on
 * it.
 *
 * Without JavaScript the button cannot work, so a noscript note says so. A local build without the SITE_CONTACT_*
 * variables (www/.env.local, see www/README.md) has nothing to reveal and says that instead.
 */
export function EmailReveal({ sealed }: { sealed: SealedContact }) {
  const [address, setAddress] = useState<string | null>(null);
  const [width, setWidth] = useState<number | null>(null);
  const link = useRef<HTMLAnchorElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (address) link.current?.focus();
  }, [address]);

  // Measured once the page's fonts are in, since a fallback face has other widths.
  useEffect(() => {
    if (!sealed) return;
    let live = true;
    (document.fonts?.ready ?? Promise.resolve()).then(() => {
      if (live && button.current) setWidth(measureName(sealed, button.current) || null);
    });
    return () => {
      live = false;
    };
  }, [sealed]);

  if (!sealed) return <span>(email address not set in this build)</span>;

  if (address) {
    return (
      <Anchor ref={link} href={`mailto:${address}`} inherit>
        {address}
      </Anchor>
    );
  }

  const reveal = (e: MouseEvent<HTMLButtonElement>) => {
    // A script's synthetic .click() is not a visitor.
    if (e.isTrusted) setAddress(`${open(sealed)}@${sealed.domain}`);
  };

  return (
    <span aria-live="polite">
      <Tooltip label="Click to reveal the email address" withArrow openDelay={150}>
        <UnstyledButton
          ref={button}
          type="button"
          onClick={reveal}
          aria-label={`Reveal the email address at ${sealed.domain}`}
          className="emailReveal"
        >
          <span
            className="emailRevealMask"
            aria-hidden
            style={{ width: `${(width ?? fromBase64url(sealed.local).length * ESTIMATE_EM).toFixed(3)}em` }}
          >
            {PLACEHOLDER}
          </span>
          <span aria-hidden>@</span>
          <span aria-hidden>{sealed.domain}</span>
        </UnstyledButton>
      </Tooltip>
      <noscript> (turn on JavaScript to see it)</noscript>
    </span>
  );
}
