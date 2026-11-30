// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

// Checks the site copy rule from www/STYLE.md, which prettier cannot: no
// semicolons, em dashes, or en dashes in MDX prose. Code blocks, inline code,
// HTML entities, MDX import/export lines, and MDX comments are exempt.
// Usage: node www/scripts/check-copy.mjs FILE...

import { readFileSync } from "node:fs";

const banned = { ";": "semicolon", "—": "em dash", "–": "en dash" };

// Blanks exempt text, keeping newlines so reported line numbers stay right.
const blank = (s) => s.replace(/[^\n]/g, "");

let found = 0;
for (const file of process.argv.slice(2)) {
  const text = readFileSync(file, "utf8")
    .replace(/^(`{3,}|~{3,}).*\n[\s\S]*?^\1[`~]*[ \t]*$/gm, blank)
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, blank);
  text.split("\n").forEach((line, i) => {
    if (/^\s*(import|export)\b/.test(line)) return;
    const prose = line.replace(/`[^`]*`/g, "").replace(/&#?\w+;/g, "");
    for (const [char, name] of Object.entries(banned)) {
      if (prose.includes(char)) {
        console.error(`${file}:${i + 1}: ${name}: ${line.trim()}`);
        found++;
      }
    }
  });
}
if (found > 0) {
  console.error(`${found} site copy problem(s): rewrite the sentence, see www/STYLE.md`);
  process.exit(1);
}
