// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

/** Site-wide constants. Kept in one place so a repo move is a one-line change. */

export const REPO_URL = process.env.NEXT_PUBLIC_REPO_URL ?? 'https://github.com/zentic-software/pshield';

export const RELEASES_URL = `${REPO_URL}/releases`;

export const ISSUES_URL = `${REPO_URL}/issues`;

/** The site's origin, without a trailing slash. NEXT_PUBLIC_SITE_URL overrides it for a build of another origin. */
export const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL ?? 'https://pshield.zenticsoftware.com').replace(/\/+$/, '');

export const SITE_NAME = 'pshield';

/** The home page's title and description, which are also the defaults for a page that sets neither. */
export const SITE_TITLE = 'pshield: a Linux sandbox for developer tools and AI agents';

export const SITE_DESCRIPTION =
  'pshield runs package managers, IDEs, and AI agents in a Linux sandbox built from one YAML file per tool. ' +
  'A profile can hand a tool a scoped credential in place of your real one.';
