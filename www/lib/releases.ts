// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import releaseJson from '@/content/release.json';

export type AssetKind = 'deb' | 'tarball' | 'checksums' | 'signature';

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
  /**
   * The release signing public key (`ssh-ed25519 AAAA...`), or empty for a release made before signing. SHA256SUMS.sig
   * is an SSH signature over SHA256SUMS by this key, under the principal SIGNER and the namespace `file`.
   */
  signingKey: string;
  /** The release has an apt index, so the apt repository at the site root lists it (false for a release made before). */
  apt: boolean;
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
    signingKey?: string;
    apt?: boolean;
    assets: { kind: string; name: string; arch: string; sha256: string }[];
  };

  return {
    version: raw.version,
    released: raw.released,
    baseUrl: raw.baseUrl,
    signingKey: (raw.signingKey ?? '').trim(),
    apt: raw.apt === true,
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

/** The signer identity (principal) the release signature is made under, as an allowed signers file names it. */
export const SIGNER = 'pshield-release';

/** The repository's copy of the signing key, so a reader can check it against a second source. */
export const SIGNERS_FILE = 'packaging/release-signers';

/** The apt repository's signing key (OpenPGP, armored), also in the source repository, apart from the downloads. */
export const APT_KEY_FILE = 'packaging/pshield-archive-keyring.asc';

/** The committed placeholder's key: ssh-ed25519 with 32 zero bytes, which no real key is. */
const PLACEHOLDER_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

/** True when the release is signed: a signing key and a SHA256SUMS.sig asset. */
export function isSigned(release: Release): boolean {
  return release.signingKey !== '' && findAsset(release, 'signature') !== undefined;
}

/** True when the committed snapshot still carries placeholder checksums or a placeholder signing key. */
export function hasPlaceholderChecksums(release: Release): boolean {
  return (
    release.signingKey === PLACEHOLDER_KEY ||
    release.assets.some((a) => a.kind !== 'checksums' && a.kind !== 'signature' && /^0+$/.test(a.sha256))
  );
}
