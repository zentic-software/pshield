// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

export type LineKind = 'cmd' | 'dim' | 'allow' | 'block' | 'plain';

export interface TerminalLine {
  text: string;
  kind?: LineKind;
}

/** One operation in the structured transcript: what ran, what came back, why. */
export interface TerminalRow {
  op: string;
  result: string;
  note?: string;
  /** `allowed` renders the result as a brand pill; `blocked` as salmon text. */
  kind: 'allowed' | 'blocked';
}

const CLASS: Record<LineKind, string> = {
  cmd: 'tCmd',
  dim: 'tDim',
  allow: 'tAllow',
  block: 'tBlock',
  plain: '',
};

interface TerminalProps {
  label?: string;
  /** Structured form (the home page's hero transcript). */
  command?: string;
  /** Lines for pshield's startup banner, drawn under the command. */
  banner?: string[];
  lead?: string;
  rows?: TerminalRow[];
  footer?: string;
  /** Free-form form, for flow diagrams and MDX. Ignored when `rows` is set. */
  lines?: TerminalLine[];
  /**
   * Plays the structured transcript once on load, as a terminal would show it:
   * the command types out, then the output prints a line at a time and a fresh
   * prompt follows. The ALLOWED pill keeps pinging. Styles are
   * `.terminalAnimated` in app/globals.css.
   */
  animate?: boolean;
}

/**
 * A terminal transcript panel.
 *
 * Two shapes. The structured one — `command` / `lead` / `rows` / `footer` —
 * is a three-column grid of operation, result,
 * and annotation, where the one allowed result is a brand pill and everything
 * refused is salmon. That alignment is the point; a `<pre>` cannot hold three
 * columns in register.
 *
 * The free-form `lines` shape stays for ASCII flow diagrams and anything MDX
 * passes in, where the whitespace *is* the content.
 */
export function Terminal({ label, command, banner, lead, rows, footer, lines, animate = false }: TerminalProps) {
  // --chars sizes the typing effect, --rows times the footer after the last row.
  const timing = animate
    ? ({ '--chars': command?.length ?? 0, '--rows': rows?.length ?? 0 } as React.CSSProperties)
    : undefined;

  return (
    <div className={animate ? 'terminal terminalAnimated' : 'terminal'} style={timing}>
      <div className="terminalBar">
        <div className="terminalDots">
          <span className="terminalDot" />
          <span className="terminalDot" />
          <span className="terminalDot" />
        </div>
        {label && <span className="terminalLabel">{label}</span>}
      </div>

      {rows ? (
        <div className="terminalBody terminalStructured">
          {command && (
            <div>
              {/* The prompt is dimmed and only the command is white. */}
              <span className="tDim">$ </span>
              <span className="tCmd tTyped">{command}</span>
              {animate && <span className="tCaret" aria-hidden />}
            </div>
          )}
          {banner && <Banner lines={banner} />}
          {lead && <div className="tDim tLead">{lead}</div>}

          <div className="terminalGrid">
            {rows.map((row, i) => (
              <div key={row.op} className="terminalGridRow" style={{ '--i': i } as React.CSSProperties}>
                <span className={row.kind === 'blocked' ? 'tBlock tOp' : 'tCmd tOp'}>{row.op}</span>
                {row.kind === 'allowed' ? (
                  <span className="tPill tVerdict">{row.result}</span>
                ) : (
                  <span className="tBlock tVerdict">{row.result}</span>
                )}
                <span className="tDim tNote">{row.note}</span>
              </div>
            ))}
          </div>

          {footer && <div className="tDim tFooter">{footer}</div>}
          {animate && (
            <div className="tPrompt" aria-hidden>
              <span className="tDim">$ </span>
              <span className="tCursor" />
            </div>
          )}
        </div>
      ) : (
        <pre className="terminalBody">
          <code>
            {(lines ?? []).map((line, i) => (
              <span key={i} className={CLASS[line.kind ?? 'plain']}>
                {line.text}
                {i < (lines ?? []).length - 1 ? '\n' : ''}
              </span>
            ))}
          </code>
        </pre>
      )}
    </div>
  );
}

/**
 * pshield's startup banner, laid out exactly as internal/banner/banner.go draws
 * it: two spaces of padding each side of the longest line, the title set into
 * the top border, and the same colours (blue box, bold cyan title, dim content).
 */
function Banner({ lines }: { lines: string[] }) {
  const pad = 2;
  const title = ' ◈ pshield ';
  const longest = Math.max(...lines.map((line) => [...line].length));
  const inner = Math.max(longest + pad * 2, title.length + 2);

  return (
    <div className="tBannerScroll">
      <pre className="tBanner">
        <Glyphs className="tBannerBox" text="┌─ " />
        <span className="tBannerTitle">
          <Glyphs text="◈ pshield" />
        </span>
        <Glyphs className="tBannerBox" text={' ' + '─'.repeat(Math.max(1, inner - title.length - 1)) + '┐'} />
        {'\n'}
        {lines.map((line) => (
          <span key={line}>
            <Glyphs className="tBannerBox" text="│" />
            {' '.repeat(pad)}
            <span className="tDim">{line}</span>
            {' '.repeat(Math.max(0, inner - pad - [...line].length))}
            <Glyphs className="tBannerBox" text="│" />
            {'\n'}
          </span>
        ))}
        <Glyphs className="tBannerBox" text={'└' + '─'.repeat(inner) + '┘'} />
      </pre>
    </div>
  );
}

/**
 * Puts every non-ASCII character in its own one-`ch` cell. Box-drawing glyphs
 * and the ◈ may come from a fallback font whose advance differs from Geist
 * Mono's, which would push the right-hand border out of line row by row. A
 * fixed cell keeps the columns true whichever font draws the glyph.
 */
function Glyphs({ text, className }: { text: string; className?: string }) {
  return (
    <span className={className}>
      {[...text].map((ch, i) =>
        ch.charCodeAt(0) < 128 ? (
          ch
        ) : (
          <span key={i} className="tGlyph">
            {ch}
          </span>
        ),
      )}
    </span>
  );
}
