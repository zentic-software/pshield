// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import releaseJson from '@/content/release.json';

export type AssetKind = 'deb' | 'tarball' | 'checksums';

export interface ReleaseAsset {
  kind: AssetKind;
  name: string;
  arch: string;
  sha256: string;
  url: string;
}

export interface Release {
  version: string;
  released: string;
  baseUrl: string;
  assets: ReleaseAsset[];
  /** Version with the leading `v` stripped — the form dpkg and the .deb filename use. */
  pkgVersion: string;
}

/**
 * Release metadata is read from a committed JSON snapshot rather than fetched at
 * build time, so `next build` stays hermetic and works without network access.
 * The committed content/release.json is a placeholder that the release process
 * fills in; see www/README.md.
 */
export function getRelease(): Release {
  const raw = releaseJson as {
    version: string;
    released: string;
    baseUrl: string;
    assets: { kind: string; name: string; arch: string; sha256: string }[];
  };

  return {
    version: raw.version,
    released: raw.released,
    baseUrl: raw.baseUrl,
    pkgVersion: raw.version.replace(/^v/, ''),
    assets: raw.assets.map((a) => ({
      kind: a.kind as AssetKind,
      name: a.name,
      arch: a.arch,
      sha256: a.sha256,
      url: `${raw.baseUrl}/${a.name}`,
    })),
  };
}

export function findAsset(release: Release, kind: AssetKind): ReleaseAsset | undefined {
  return release.assets.find((a) => a.kind === kind);
}

/** True when the committed snapshot still carries placeholder checksums. */
export function hasPlaceholderChecksums(release: Release): boolean {
  return release.assets.some((a) => a.kind !== 'checksums' && /^0+$/.test(a.sha256));
}
