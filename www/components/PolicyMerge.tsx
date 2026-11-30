// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import type { ReactNode } from 'react';
import { IconEqual, IconPlus } from '@tabler/icons-react';

interface Layer {
  title: string;
  op: string;
  source: ReactNode;
  adds: string[];
  note?: ReactNode;
}

/* One example traced through every layer: `npm run dev` in a registered project. */
const LAYERS: Layer[] = [
  {
    title: 'Tool profile',
    op: 'Base',
    source: (
      <>
        <code>/etc/pshield/npm.yaml</code>, else the shipped default
      </>
    ),
    adds: ['tcp://*.npmjs.org:443', 'rw: $PWD, $HOME/.npm'],
  },
  {
    title: 'Profiles it includes',
    op: 'Union',
    source: (
      <>
        Its <code>include:</code> list, one level deep
      </>
    ),
    adds: [],
    note: (
      <>
        Adds every grant of each included profile. An included profile&apos;s own <code>include:</code> is ignored.
      </>
    ),
  },
  {
    title: 'Workspace config',
    op: 'Append or overwrite',
    source: (
      <>
        <code>.pshield/config.yaml</code> and the files it includes, read as one
      </>
    ),
    adds: ['tcp://staging.internal.example:443'],
    note: (
      <>
        <code>append:</code> adds to a list. <code>overwrite:</code> replaces it, and <code>[]</code> empties it.
      </>
    ),
  },
  {
    title: 'Matching command rule',
    op: 'This command only',
    source: (
      <>
        The first <code>commands:</code> rule that matches, here <code>npm run dev **</code>
      </>
    ),
    adds: ['forward_sandbox_to_host: [3000]'],
  },
];

const RESULT = ['*.npmjs.org:443', 'staging.internal.example:443', '$PWD and ~/.npm read-write', 'port 3000 to the host'];

/**
 * The order in which configuration merges into one policy, as a numbered stack
 * with one example traced through it. Available inside MDX as `<PolicyMerge />`.
 */
export function PolicyMerge() {
  return (
    <figure className="dg">
      <ol className="dgStack">
        {LAYERS.map((layer, i) => (
          <li key={layer.title} className="dgLayer">
            <span className="dgLayerNum">{i + 1}</span>
            <div className="dgLayerCard">
              <div className="dgLayerTop">
                <span className="dgLayerTitle">{layer.title}</span>
                <span className="dgOp">{layer.op}</span>
              </div>
              <span className="dgLayerSource">{layer.source}</span>
              {layer.adds.length > 0 && (
                <ul className="dgChips">
                  {layer.adds.map((a) => (
                    <li key={a}>
                      <IconPlus size={12} stroke={2.4} aria-hidden /> {a}
                    </li>
                  ))}
                </ul>
              )}
              {layer.note && <span className="dgLayerNote">{layer.note}</span>}
            </div>
          </li>
        ))}
        <li className="dgLayer dgLayerResult">
          <span className="dgLayerNum">
            <IconEqual size={14} stroke={2.4} aria-hidden />
          </span>
          <div className="dgLayerCard">
            <div className="dgLayerTop">
              <span className="dgLayerTitle">One policy</span>
              <span className="dgOp">npm run dev in this project</span>
            </div>
            <ul className="dgChips">
              {RESULT.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </div>
        </li>
      </ol>
      <figcaption className="dgCaption">
        The site-wide mounts in /etc/pshield/config.yaml are added to every sandbox after this, and no layer can remove
        them.
      </figcaption>
    </figure>
  );
}
