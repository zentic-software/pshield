// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import fs from 'node:fs';
import path from 'node:path';

/**
 * The vendor profiles that ship with pshield, read from `config/*.yaml` at
 * build time rather than hand-listed.
 *
 * The point is that the landing page cannot drift from reality: adding
 * `config/deno.yaml` makes it appear on the site with no edit here. Only the
 * grouping is declared, because a filename cannot say whether `uv` is a Python
 * tool.
 */
const CONFIG_DIR = path.join(process.cwd(), '..', 'config');

/** Site config, not a tool profile. */
const NOT_A_TOOL = new Set(['config']);

interface Group {
  label: string;
  members: string[];
}

/**
 * Declared grouping. A profile missing from every group still appears, under
 * "Other" — a new tool should show up on the site rather than fail the build
 * or vanish silently.
 */
const GROUPS: Group[] = [
  { label: 'Node', members: ['npm', 'npx', 'pnpm', 'yarn'] },
  { label: 'Python', members: ['pip', 'pip3', 'uv', 'conda', 'conda-lock'] },
  { label: 'Build and tooling', members: ['go', 'mvn', 'cargo', 'make', 'nvm'] },
  { label: 'IDEs', members: ['jetbrains', 'idea', 'pycharm', 'goland', 'clion', 'rustrover'] },
  { label: 'Agents', members: ['claude', 'codex', 'qwen', 'pi', 'opencode'] },
];

export interface ToolGroup {
  label: string;
  tools: string[];
}

function shippedProfiles(): string[] {
  let entries: string[];
  try {
    entries = fs.readdirSync(CONFIG_DIR);
  } catch {
    throw new Error(
      `tools: cannot read ${CONFIG_DIR}. The landing page reads the vendor profiles from the repo's ` +
        `config/ directory at build time; this resolves relative to www/, so it breaks if the site is ` +
        `built from outside the repo.`,
    );
  }

  return entries
    .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
    .map((f) => f.replace(/\.ya?ml$/, ''))
    .filter((name) => !NOT_A_TOOL.has(name))
    .sort();
}

/** Grouped tool names for the landing page, in declared group order. */
export function toolGroups(): ToolGroup[] {
  const shipped = new Set(shippedProfiles());
  const out: ToolGroup[] = [];

  for (const group of GROUPS) {
    // Intersect with what actually ships, so removing a profile removes it here.
    const tools = group.members.filter((m) => shipped.has(m));
    if (tools.length) out.push({ label: group.label, tools });
  }

  const grouped = new Set(GROUPS.flatMap((g) => g.members));
  const ungrouped = [...shipped].filter((t) => !grouped.has(t)).sort();
  if (ungrouped.length) out.push({ label: 'Other', tools: ungrouped });

  return out;
}

export function toolCount(): number {
  return shippedProfiles().length;
}
