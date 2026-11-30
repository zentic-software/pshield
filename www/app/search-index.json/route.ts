// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { buildSearchIndex } from '@/lib/searchIndex';

// Rendered once by `next build` into out/search-index.json. See lib/searchIndex.ts.
export const dynamic = 'force-static';

export function GET() {
  return Response.json(buildSearchIndex());
}
