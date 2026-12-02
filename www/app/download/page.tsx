// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

import { Link } from '@/components/Link';
import type { Metadata } from 'next';
import { Alert, Anchor, Badge, Box, Button, Card, Code, Group, SimpleGrid, Stack, Text, Title } from '@mantine/core';
import { IconAlertTriangle, IconDownload, IconFileZip, IconPackage } from '@tabler/icons-react';

import { CommandBlock } from '@/components/CommandBlock';
import {
  APT_KEY_FILE,
  SIGNER,
  SIGNERS_FILE,
  findAsset,
  getRelease,
  hasPlaceholderChecksums,
  isSigned,
} from '@/lib/releases';
import { pageMetadata } from '@/lib/seo';
import { RELEASES_URL, REPO_URL, SITE_URL } from '@/lib/site';

export const metadata: Metadata = pageMetadata({
  title: 'Download',
  description:
    'Prebuilt pshield packages for amd64, arm64, and riscv64, a Debian package and a portable tarball, with the ' +
    'signed checksums to verify them before installing.',
  path: '/download/',
});

export default function DownloadPage() {
  const release = getRelease();
  const deb = findAsset(release, 'deb');
  const tarball = findAsset(release, 'tarball');
  const checksums = findAsset(release, 'checksums');
  const signature = findAsset(release, 'signature');
  const debName = deb?.name ?? 'pshield.deb';
  const tarballName = tarball?.name ?? 'pshield-linux-amd64.tar.gz';
  const checksumsName = checksums?.name ?? 'SHA256SUMS';
  // The raw file on the source repository's main branch, as the installation guide fetches it.
  const aptKeyUrl = `${REPO_URL.replace('https://github.com/', 'https://raw.githubusercontent.com/')}/main/${APT_KEY_FILE}`;
  const signed = isSigned(release);
  const signersUrl = `${REPO_URL}/blob/main/${SIGNERS_FILE}`;
  const packages = release.assets.filter((a) => a.kind !== 'checksums' && a.kind !== 'signature');

  return (
    <Box className="section" py={{ base: 40, sm: 64 }}>
      <Stack gap={48}>
        <Stack gap="md">
          <Group gap="xs">
            <Badge variant="light" color="shield" ff="var(--mantine-font-family-monospace)">
              {release.version}
            </Badge>
            <Text size="sm" c="dimmed">
              released {release.released}
            </Text>
          </Group>

          <Title order={1}>Download pshield</Title>
          <Text c="dimmed">pshield runs on Linux. An alternate backend for macOS is under development.</Text>
        </Stack>

        {hasPlaceholderChecksums(release) && (
          <Alert
            variant="light"
            color="yellow"
            icon={<IconAlertTriangle size={18} />}
            title="Placeholder checksums in this build"
          >
            This is a local build of the site. <Code>www/content/release.json</Code> carries zeroed SHA-256 values and
            a zeroed signing key, so the checksums and the key below are placeholders. Take the real ones from the
            published download page or the release itself.
          </Alert>
        )}

        {/* ---------------------------------------------------------------- */}
        {/* Artifacts                                                        */}
        {/* ---------------------------------------------------------------- */}
        <Stack gap="md">
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="lg">
            <Card withBorder radius="md" padding="lg">
              <Stack gap="md">
                <Group gap="sm">
                  <IconPackage size={22} stroke={1.6} color="var(--mantine-color-shield-6)" />
                  <Text fw={650}>Debian package{deb ? `, ${deb.arch}` : ''}</Text>
                </Group>

                <Text size="sm" c="dimmed">
                  For Debian and Ubuntu. Installs <Code>bubblewrap</Code> and <Code>xdg-dbus-proxy</Code> for you.
                </Text>

                {deb && (
                  <Button
                    component="a"
                    href={deb.url}
                    leftSection={<IconDownload size={17} stroke={1.8} />}
                    fullWidth
                  >
                    {deb.name}
                  </Button>
                )}
              </Stack>
            </Card>

            <Card withBorder radius="md" padding="lg">
              <Stack gap="md">
                <Group gap="sm">
                  <IconFileZip size={22} stroke={1.6} color="var(--mantine-color-shield-6)" />
                  <Text fw={650}>Portable tarball{tarball ? `, ${tarball.arch}` : ''}</Text>
                </Group>

                <Text size="sm" c="dimmed">
                  For any other Linux host. Install <Code>bubblewrap</Code> yourself first.
                </Text>

                {tarball && (
                  <Button
                    component="a"
                    href={tarball.url}
                    variant="default"
                    leftSection={<IconDownload size={17} stroke={1.8} />}
                    fullWidth
                  >
                    {tarball.name}
                  </Button>
                )}
              </Stack>
            </Card>
          </SimpleGrid>

          <details>
            <Text component="summary" size="sm" fw={600} style={{ cursor: 'pointer' }}>
              Other architectures and checksums
            </Text>

            <Stack gap="xs" mt="sm">
              {packages.map((a) => (
                <Stack key={a.name} gap={2}>
                  <Anchor href={a.url} size="sm" ff="var(--mantine-font-family-monospace)">
                    {a.name}
                  </Anchor>
                  <Text size="xs" c="dimmed" ff="var(--mantine-font-family-monospace)" style={{ wordBreak: 'break-all' }}>
                    sha256 {a.sha256}
                  </Text>
                </Stack>
              ))}

              <Group gap="md" mt="xs">
                {checksums && (
                  <Anchor href={checksums.url} size="sm">
                    SHA256SUMS
                  </Anchor>
                )}
                {signed && signature && (
                  <Anchor href={signature.url} size="sm">
                    {signature.name}
                  </Anchor>
                )}
                <Anchor href={RELEASES_URL} size="sm">
                  Releases on GitHub
                </Anchor>
              </Group>
            </Stack>
          </details>
        </Stack>

        {/* ---------------------------------------------------------------- */}
        {/* Verify, then install                                             */}
        {/* ---------------------------------------------------------------- */}
        <Stack gap="lg">
          <Stack gap="xs">
            <Title order={2}>Verify and install</Title>
            {signed ? (
              <Text c="dimmed" maw={760}>
                Zentic&apos;s release build signs <Code>SHA256SUMS</Code> with the key below. The signature proves who
                produced the checksum list, and the checksums then prove that each file matches it. The same key is in
                the source repository as{' '}
                <Anchor href={signersUrl} inherit>
                  <Code>{SIGNERS_FILE}</Code>
                </Anchor>
                , so you can check that it does not come only from this site.
              </Text>
            ) : (
              <Text c="dimmed" maw={760}>
                The checksum confirms that the file arrived intact. It does not prove who built it.
              </Text>
            )}
          </Stack>

          {signed && (
            <Text size="xs" c="dimmed" ff="var(--mantine-font-family-monospace)" style={{ wordBreak: 'break-all' }}>
              {release.signingKey}
            </Text>
          )}

          <CommandBlock
            label="download and verify"
            command={[
              '# a new, empty directory that only you can read, so no earlier download is checked by mistake',
              'cd "$(mktemp -d)"',
              `BASE="${release.baseUrl}"`,
              '',
              `wget -O ${debName} "$BASE/${debName}"`,
              `# for any other Linux, the tarball instead: wget -O ${tarballName} "$BASE/${tarballName}"`,
              `wget -O ${checksumsName} "$BASE/${checksumsName}"`,
              ...(signed && signature
                ? [
                    `wget -O ${signature.name} "$BASE/${signature.name}"`,
                    '',
                    `# the release signing key, also in ${SIGNERS_FILE} in the source repository`,
                    `echo '${SIGNER} ${release.signingKey}' > pshield-signers`,
                    '',
                    '# --ignore-missing checks only the files you downloaded',
                    `ssh-keygen -Y verify -f pshield-signers -I ${SIGNER} -n file -s ${signature.name} < ${checksumsName} &&`,
                    `  sha256sum --ignore-missing -c ${checksumsName}`,
                  ]
                : [
                    '',
                    '# --ignore-missing checks only the files you downloaded',
                    `sha256sum --ignore-missing -c ${checksumsName}`,
                  ]),
            ].join('\n')}
          />

          <Text c="dimmed" size="sm" maw={760}>
            If a check fails, do not install the file. Otherwise install it from the same terminal, in the directory the
            commands above made.
          </Text>

          {/* With an apt index, Debian and Ubuntu get the repository, full width: its setup is the longest block. */}
          <SimpleGrid cols={{ base: 1, md: release.apt ? 1 : 2 }} spacing="lg">
            <Stack gap="sm">
              <Text fw={600} size="sm">
                Debian or Ubuntu
              </Text>
              {release.apt ? (
                <>
                  <Text size="sm" c="dimmed" maw={760}>
                    Add the apt repository once, and apt installs pshield and keeps it up to date with the rest of the
                    system. apt checks every package against the repository&apos;s signing key, which comes from the
                    source repository.
                  </Text>
                  <CommandBlock
                    label="add the apt repository, then install"
                    command={[
                      'sudo install -d -m 0755 /etc/apt/keyrings',
                      `wget -qO- ${aptKeyUrl} |`,
                      '  sudo tee /etc/apt/keyrings/pshield.asc >/dev/null',
                      '',
                      "sudo tee /etc/apt/sources.list.d/pshield.sources >/dev/null <<'END'",
                      'Types: deb',
                      `URIs: ${SITE_URL}/`,
                      'Suites: stable',
                      'Components: main',
                      'Signed-By: /etc/apt/keyrings/pshield.asc',
                      'END',
                      '',
                      'sudo apt update',
                      'sudo apt install pshield',
                    ].join('\n')}
                  />
                  <Text size="sm" c="dimmed" maw={760}>
                    After that, <Code>sudo apt upgrade</Code> installs each new release. To install the file you
                    downloaded and checked above instead: <Code>sudo apt install ./{debName}</Code>
                  </Text>
                </>
              ) : (
                <CommandBlock command={`sudo apt install ./${debName}`} />
              )}
            </Stack>

            <Stack gap="sm">
              <Text fw={600} size="sm">
                Any other Linux
              </Text>
              <CommandBlock
                command={[
                  `tar xzf ${tarball?.name ?? 'pshield-linux-amd64.tar.gz'}`,
                  `sudo ./${(tarball?.name ?? 'pshield').replace(/\.tar\.gz$/, '')}/install.sh`,
                ].join('\n')}
              />
            </Stack>
          </SimpleGrid>
        </Stack>

        {/* ---------------------------------------------------------------- */}
        {/* After installing                                                 */}
        {/* ---------------------------------------------------------------- */}
        <Stack gap="lg">
          <Title order={2}>Finish the setup</Title>

          <CommandBlock
            label="finish the setup"
            command={[
              'systemctl --user start pshield-service',
              'sudo pshield pwd allow /path/to/project',
              'pshield aliases install',
              'source ~/.bashrc',
            ].join('\n')}
          />

          <Text size="sm" c="dimmed">
            The{' '}
            <Anchor component={Link} href="/docs/install">
              installation guide
            </Anchor>{' '}
            explains each step and how to build from source. The{' '}
            <Anchor component={Link} href="/docs/quickstart">
              quickstart
            </Anchor>{' '}
            walks through sandboxing a first tool.
          </Text>
        </Stack>
      </Stack>
    </Box>
  );
}
