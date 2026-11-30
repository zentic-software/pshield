// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { CSSProperties, ReactNode } from 'react';

/*
 * Building blocks for the docs figures (Architecture, Forwarding, ActionCall).
 * Styles are the `.dg*` rules in app/globals.css.
 *
 * A figure is a stack of lanes. Each lane is a CSS grid whose columns and
 * named areas the figure passes in, once for the docs column (576px beside the
 * TOC) and once for narrow screens, where every lane stacks to one column and
 * every arrow points down. Grid areas name single letters by convention: nodes
 * a to e, arrows x to z, facts f. A Row puts lanes side by side instead.
 */

/** Main column, arrow gutter, side column. */
export const DEFAULT_COLS = 'minmax(0, 5fr) 72px minmax(0, 4fr)';

type Kind = 'pshield' | 'external' | 'secret';

const rows = (areas: string[]) => areas.map((r) => `'${r}'`).join(' ');

export function Figure({
  legend = [],
  flush = false,
  animate = false,
  children,
}: {
  legend?: { swatch: Kind | 'sandbox'; text: string }[];
  /** No vertical margin, for a figure placed in a layout that spaces its children. */
  flush?: boolean;
  /** Sets the sandbox outlines marching. Off by default, so docs figures stay still. */
  animate?: boolean;
  children: ReactNode;
}) {
  const className = ['dg', flush && 'dgFlush', animate && 'dgAnimated'].filter(Boolean).join(' ');
  return (
    <figure className={className}>
      {children}
      {legend.length > 0 && (
        <figcaption className="dgCaption">
          {legend.map((l) => (
            <span key={l.text} className="dgLegend">
              <span className={`dgSwatch dgSwatch-${l.swatch}`} aria-hidden /> {l.text}
            </span>
          ))}
        </figcaption>
      )}
    </figure>
  );
}

export function Lane({
  step,
  name,
  where,
  sandbox = false,
  cols = DEFAULT_COLS,
  areas,
  narrow,
  narrowCols = 'minmax(0, 1fr)',
  heads,
  children,
}: {
  step?: number;
  name: string;
  where?: string;
  /** Draws the lane as the sandbox: tinted, with a dashed border. */
  sandbox?: boolean;
  cols?: string;
  areas: string[];
  narrow: string[];
  narrowCols?: string;
  /** Column labels above the grid, one per column (null for none). Hidden when narrow. */
  heads?: (string | null)[];
  children: ReactNode;
}) {
  const style = {
    '--dg-cols': cols,
    '--dg-areas': rows(areas),
    '--dg-cols-narrow': narrowCols,
    '--dg-areas-narrow': rows(narrow),
  } as CSSProperties;

  return (
    <section className={sandbox ? 'dgLane dgLaneSandbox' : 'dgLane'} style={style}>
      {sandbox && (
        // The dashed outline, drawn as SVG so the dashes can march in an
        // animated figure. A CSS dashed border cannot be animated.
        <svg className="dgMarch" aria-hidden>
          <rect width="100%" height="100%" rx="15.25" />
        </svg>
      )}
      <header className="dgLaneHead">
        {step !== undefined && <span className="dgStep">{step}</span>}
        <span className="dgLaneName">{name}</span>
        {where && <span className="dgLaneWhere">{where}</span>}
      </header>
      {heads && (
        <div className="dgHeads">
          {heads.map((h, i) => (
            <span key={i}>{h}</span>
          ))}
        </div>
      )}
      <div className="dgGrid">{children}</div>
    </section>
  );
}

export function Node({
  area,
  kind = 'external',
  inside = false,
  icon,
  title,
  mono = false,
  children,
}: {
  area: string;
  kind?: Kind;
  /** Runs inside the sandbox. Drawn tinted and dashed, like the sandbox lane. */
  inside?: boolean;
  icon: ReactNode;
  title: string;
  mono?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={`dgNode dgNode-${kind}${inside ? ' dgNodeInside' : ''}`} style={{ gridArea: area }}>
      <span className="dgIcon" aria-hidden>
        {icon}
      </span>
      <span className="dgNodeText">
        <span className={mono ? 'dgTitle dgMono' : 'dgTitle'}>{title}</span>
        <span className="dgDesc">{children}</span>
      </span>
    </div>
  );
}

/**
 * A labelled arrow between two nodes of one lane, or between two lanes of a
 * Row (no area). Every arrow points down when its lane or row stacks.
 */
export function Arrow({ area, label, dir }: { area?: string; label: string; dir: 'right' | 'left' | 'down' }) {
  return (
    <div className={`dgArrow dgArrow-${dir}`} style={area ? { gridArea: area } : undefined}>
      <span className="dgArrowLabel">{label}</span>
      <span className="dgArrowLine" aria-hidden />
    </div>
  );
}

/** A labelled arrow from one lane down into the next, on the main column. */
export function Drop({ label, cols = DEFAULT_COLS }: { label: string; cols?: string }) {
  return (
    <div className="dgDrop" style={{ '--dg-cols': cols } as CSSProperties}>
      <div className="dgDropCell">
        <span className="dgArrowLine" aria-hidden />
        <span className="dgArrowLabel">{label}</span>
      </div>
    </div>
  );
}

/** Short statements set beside the nodes, as pills. */
export function Facts({ area, items }: { area: string; items: { icon: ReactNode; text: string }[] }) {
  return (
    <ul className="dgFacts" style={{ gridArea: area }}>
      {items.map((item) => (
        <li key={item.text}>
          {item.icon} {item.text}
        </li>
      ))}
    </ul>
  );
}

/** A plus sign between two nodes that combine, such as a profile and a workspace config. */
export function Plus({ area }: { area: string }) {
  return (
    <div className="dgPlus" style={{ gridArea: area }} aria-hidden>
      <span>+</span>
    </div>
  );
}

/**
 * A footnote under the lane before it in a Row, such as the one an asterisk in
 * its `where` points to. Wide, it takes the row below that lane's column.
 */
export function LaneNote({ children }: { children: ReactNode }) {
  return <p className="dgLaneNote">{children}</p>;
}

/**
 * Lanes side by side, joined by right arrows, for a figure wider than the docs
 * column. Below 860px of figure width the lanes stack and the arrows point down.
 */
export function Row({ children }: { children: ReactNode }) {
  return <div className="dgRow">{children}</div>;
}
