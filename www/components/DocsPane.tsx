// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { useEffect, useRef } from 'react';

/**
 * One side column of the docs grid. The `aside` is an empty slot in the grid,
 * and the pane inside it is `position: fixed` (globals.css), so the pane and
 * the page scroll separately. The pane runs from the header to the bottom of
 * the window, and shrinks as the footer scrolls into view, rather than sliding
 * up under it. That way the pane always fits on screen and every link is
 * reachable by scrolling the pane itself.
 *
 * Being fixed, the pane adds nothing to the grid's height, so sizing it from
 * the bottom of `.docsShell` cannot feed back into that bottom.
 */
export function DocsPane({ className, children }: { className: string; children: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const pane = ref.current;
    const shell = pane?.closest<HTMLElement>('.docsShell');
    if (!pane || !shell) return;

    let frame = 0;
    const fit = () => {
      frame = 0;
      const bottom = Math.min(window.innerHeight, shell.getBoundingClientRect().bottom);
      pane.style.height = `${Math.max(bottom - pane.getBoundingClientRect().top, 0)}px`;
    };
    const schedule = () => {
      frame ||= requestAnimationFrame(fit);
    };

    fit();
    window.addEventListener('scroll', schedule, { passive: true });
    window.addEventListener('resize', schedule);
    // The shell changes height on every client-side page change, since the
    // sidebar's pane outlives the page.
    const observer = new ResizeObserver(schedule);
    observer.observe(shell);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('scroll', schedule);
      window.removeEventListener('resize', schedule);
      observer.disconnect();
    };
  }, []);

  return (
    <aside className={className}>
      <div ref={ref} className="docsPane">
        {children}
      </div>
    </aside>
  );
}
