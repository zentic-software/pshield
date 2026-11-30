// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

/**
 * A dark YAML panel for the landing page, sharing the terminal's chrome.
 *
 * Highlighting is hand-rolled rather than shiki: shiki is wired into the MDX
 * pipeline only, and pulling it into a client bundle for one static snippet
 * would cost more than it returns. Three rules cover this file — comments dim,
 * `{project_root}` in the brand colour because it is the thing the section is
 * about, and everything else body-coloured.
 */
const TOKEN = '{project_root}';

function renderLine(line: string, i: number) {
  const trimmed = line.trimStart();

  if (trimmed.startsWith('#')) {
    return (
      <span key={i} className="tDim">
        {line}
        {'\n'}
      </span>
    );
  }

  if (line.includes(TOKEN)) {
    const [before, after] = line.split(TOKEN);
    return (
      <span key={i}>
        {before}
        <span className="cfgToken">{TOKEN}</span>
        {after}
        {'\n'}
      </span>
    );
  }

  return (
    <span key={i}>
      {line}
      {'\n'}
    </span>
  );
}

export function ConfigPanel({ filename, lines }: { filename: string; lines: string[] }) {
  return (
    <div className="terminal">
      <div className="terminalBar">
        <div className="terminalDots">
          <span className="terminalDot" />
          <span className="terminalDot" />
          <span className="terminalDot" />
        </div>
        <span className="terminalLabel">{filename}</span>
      </div>
      <pre className="terminalBody configBody">
        <code>{lines.map(renderLine)}</code>
      </pre>
    </div>
  );
}
