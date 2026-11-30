// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { DocsPane } from '@/components/DocsPane';
import { DocsSidebar } from '@/components/DocsSidebar';
import { navTree } from '@/lib/docs';

/**
 * The sidebar lives here rather than in the page so it survives navigation
 * between docs pages: a page-level sidebar remounts on every link and loses
 * its scroll position, hiding the link just clicked when the nav is taller
 * than the window. The page supplies the other two grid columns.
 */
export default function DocsLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="docsShell">
      <DocsPane className="docsSidebar">
        <DocsSidebar nav={navTree()} />
      </DocsPane>
      {children}
    </div>
  );
}
