// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: LicenseRef-Zentic-Proprietary

'use client';

import { useEffect, useState } from 'react';
import { Alert, Anchor, Button, Checkbox, Group, Loader, Paper, Select, Stack, Table, Text, TextInput } from '@mantine/core';
import { IconAlertTriangle, IconBrandGithub, IconCircleCheck, IconDownload, IconPrinter } from '@tabler/icons-react';

import { EmailReveal } from '@/components/EmailReveal';
import { Link } from '@/components/Link';
import type { SealedContact } from '@/lib/contact-types';
import { COUNTRIES } from '@/lib/countries';

/**
 * Talks to the CLA signing service, which shares this site's origin under /cla/api/. Sign-in is GitHub's own login, from which the service reads the verified
 * account before revoking the token, so the form only asks for what GitHub cannot supply: legal name, email, and country.
 */

type Session =
  | { state: 'loading' }
  | { state: 'unavailable' }
  | { state: 'signed-out' }
  | { state: 'signed-in'; login: string; signed: boolean };

const ERRORS: Record<string, string> = {
  expired: 'The sign-in took too long or the page was reopened. Sign in again.',
  state: 'The sign-in could not be verified. Sign in again.',
  denied: 'GitHub sign-in was cancelled.',
};

const countryOptions = COUNTRIES.map(([value, label]) => ({ value, label }));
const countryName = new Map(COUNTRIES);

/** The contributor's own signature record, returned by the service after signing (and by /cla/api/receipt). */
interface Receipt {
  github_id: number;
  github_login: string;
  legal_name: string;
  email: string;
  country: string;
  cla_version: string;
  cla_sha256: string;
  signed_at: string;
}

function receiptRows(r: Receipt): Array<[string, string]> {
  return [
    ['Agreement', `pshield Individual Contributor License Agreement, version ${r.cla_version}`],
    ['Agreement text SHA-256', r.cla_sha256],
    ['GitHub account', `@${r.github_login} (ID ${r.github_id})`],
    ['Legal name', r.legal_name],
    ['Email address', r.email],
    ['Country', `${countryName.get(r.country) ?? r.country} (${r.country})`],
    ['Signed (UTC)', r.signed_at],
  ];
}

function downloadReceipt(r: Receipt) {
  const lines = [
    'pshield Contributor License Agreement: signature receipt',
    '',
    ...receiptRows(r).map(([k, v]) => `${k}: ${v}`),
    '',
    `Agreement text: ${window.location.origin}/cla/`,
    'Agreement with: Zentic Software Inc.',
    `Questions: ${window.location.origin}/contact/`,
    '',
  ];
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `pshield-cla-${r.cla_version}-${r.github_login}.txt`;
  a.click();
  URL.revokeObjectURL(url);
}

export function ClaSignPanel({ version, contact }: { version: string; contact: SealedContact }) {
  const [session, setSession] = useState<Session>({ state: 'loading' });
  const [pr, setPr] = useState<number | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [form, setForm] = useState({ legalName: '', email: '', country: null as string | null, agree: false });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<{ rechecked: boolean } | null>(null);
  const [receipt, setReceipt] = useState<Receipt | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const prParam = params.get('pr');
    if (prParam && /^[1-9][0-9]{0,9}$/.test(prParam)) setPr(Number(prParam));
    const error = params.get('error');
    if (error) setNotice(ERRORS[error] ?? 'Sign-in failed. Try again.');

    fetch('/cla/api/session', { credentials: 'same-origin' })
      .then(async (res) => {
        if (!res.ok) throw new Error(String(res.status));
        const data = await res.json();
        setSession(data.authenticated ? { state: 'signed-in', login: data.login, signed: data.signed } : { state: 'signed-out' });
        // Already signed on an earlier visit: fetch the stored record so the receipt can be shown and saved again.
        if (data.authenticated && data.signed) {
          const r = await fetch('/cla/api/receipt', { credentials: 'same-origin' });
          if (r.ok) setReceipt((await r.json()).receipt);
        }
      })
      .catch(() => setSession({ state: 'unavailable' }));
  }, []);

  const loginHref = `/cla/api/login${pr ? `?pr=${pr}` : ''}`;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setFieldErrors({});
    setNotice(null);
    try {
      const res = await fetch('/cla/api/sign', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          legal_name: form.legalName,
          email: form.email,
          country: form.country,
          agree: form.agree,
          cla_version: version,
          pr,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setResult({ rechecked: Boolean(data.rechecked) });
        if (data.receipt) setReceipt(data.receipt);
        if (session.state === 'signed-in') setSession({ ...session, signed: true });
      } else if (res.status === 422 && data.fields) {
        setFieldErrors(data.fields);
      } else if (res.status === 401) {
        setSession({ state: 'signed-out' });
        setNotice('Your sign-in expired. Sign in again to continue.');
      } else {
        setNotice('The signature could not be recorded. Try again in a moment.');
      }
    } catch {
      setNotice('The signature could not be recorded. Check your connection and try again.');
    } finally {
      setSubmitting(false);
    }
  }

  async function signOut() {
    await fetch('/cla/api/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => undefined);
    setSession({ state: 'signed-out' });
    setResult(null);
    setReceipt(null);
  }

  return (
    <Paper id="sign" withBorder p="lg" radius="md">
      <Stack gap="md">
        <Text fw={600} size="lg">
          Sign version {version}
        </Text>

        {notice && (
          <Alert color="yellow" icon={<IconAlertTriangle size={18} />}>
            {notice}
          </Alert>
        )}

        {session.state === 'loading' && <Loader size="sm" />}

        {session.state === 'unavailable' && (
          <Alert color="yellow" icon={<IconAlertTriangle size={18} />}>
            Signing is unavailable right now. Try again later, or write to <EmailReveal sealed={contact} />.
          </Alert>
        )}

        {session.state === 'signed-out' && (
          <Stack gap="sm">
            <Text size="sm">
              Sign in with GitHub so the signature is linked to the account you contribute from. The same GitHub App runs
              the CLA check on pull requests, so GitHub says it can act on your behalf. The signing service uses your
              sign-in only to read your GitHub account ID and username, and then revokes it.
            </Text>
            <Group>
              <Button component="a" href={loginHref} leftSection={<IconBrandGithub size={18} />}>
                Sign in with GitHub
              </Button>
            </Group>
          </Stack>
        )}

        {session.state === 'signed-in' && (session.signed || result) && (
          <Stack gap="md">
            <Alert color="green" icon={<IconCircleCheck size={18} />} title="Signed">
              <Text size="sm">
                @{session.login} has signed version {version} of the agreement.{' '}
                {result && !result.rechecked
                  ? 'If a pull request still shows the check as failing, comment /cla check on it.'
                  : 'Open pull requests are re-checked automatically.'}
              </Text>
            </Alert>

            {receipt && (
              <Stack gap="xs">
                <Text fw={600}>Your signature receipt</Text>
                <Table withTableBorder withColumnBorders fz="sm" layout="fixed">
                  <Table.Tbody>
                    {receiptRows(receipt).map(([label, value]) => (
                      <Table.Tr key={label}>
                        <Table.Th w="34%">{label}</Table.Th>
                        <Table.Td style={{ wordBreak: 'break-all' }}>{value}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
                <Text size="xs" c="dimmed">
                  Keep a copy for your records. Printing saves the full agreement together with this receipt.
                </Text>
                <Group className="no-print">
                  <Button variant="light" leftSection={<IconPrinter size={18} />} onClick={() => window.print()}>
                    Print or save as PDF
                  </Button>
                  <Button variant="light" leftSection={<IconDownload size={18} />} onClick={() => downloadReceipt(receipt)}>
                    Download receipt
                  </Button>
                </Group>
              </Stack>
            )}
          </Stack>
        )}

        {session.state === 'signed-in' && !session.signed && !result && (
          <form onSubmit={submit} noValidate>
            <Stack gap="sm">
              <Text size="sm">
                Signing as <strong>@{session.login}</strong>.
              </Text>
              <TextInput
                label="Full legal name"
                autoComplete="name"
                required
                value={form.legalName}
                onChange={(e) => setForm({ ...form, legalName: e.currentTarget.value })}
                error={fieldErrors.legal_name}
              />
              <TextInput
                label="Email address"
                type="email"
                autoComplete="email"
                required
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.currentTarget.value })}
                error={fieldErrors.email}
              />
              <Select
                label="Country"
                placeholder="Choose your country"
                data={countryOptions}
                searchable
                required
                value={form.country}
                onChange={(value) => setForm({ ...form, country: value })}
                error={fieldErrors.country}
              />
              <Checkbox
                checked={form.agree}
                onChange={(e) => setForm({ ...form, agree: e.currentTarget.checked })}
                error={fieldErrors.agree ?? fieldErrors.cla_version}
                label={
                  <>
                    I have read the pshield Contributor License Agreement, version {version}, above and agree to it.
                    Ticking this box and selecting Sign is my electronic signature.
                  </>
                }
              />
              <Text size="xs" c="dimmed">
                How Zentic handles this information is set out in the{' '}
                <Anchor component={Link} href="/cla/privacy" size="xs">
                  CLA privacy notice
                </Anchor>
                .
              </Text>
              <Group>
                <Button type="submit" loading={submitting}>
                  Sign
                </Button>
                <Button variant="subtle" onClick={signOut}>
                  Sign out
                </Button>
              </Group>
            </Stack>
          </form>
        )}
      </Stack>
    </Paper>
  );
}
