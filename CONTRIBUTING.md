# Contributing to pshield

pshield is developed by [Zentic Software Inc.](https://zenticsoftware.com) and is open source under the Mozilla Public
License 2.0 (`MPL-2.0`), see [LICENSE](LICENSE). Zentic also offers commercial licences and support (see
[Contact](https://pshield.zenticsoftware.com/contact/)). The vendor tool profiles in `config/` are CC0 1.0. The website
under `www/` is proprietary to Zentic Software Inc. (see [www/LICENSE](www/LICENSE)).

## Contributor License Agreement

Every contributor accepts the [pshield Individual Contributor License Agreement](CLA.md) before their first change is
merged. A pull request from someone without a CLA on file is not merged, whatever its size.

The CLA leaves you the copyright in your contribution. It gives Zentic a licence to it that includes the right to
sublicense. That is what lets Zentic offer commercial licences to pshield, contributions included, alongside the MPL,
and release future versions under different terms. Releases already published under the MPL stay available under the MPL
permanently, your contributions included.

Sign at [pshield.zenticsoftware.com/cla](https://pshield.zenticsoftware.com/cla): sign in with the GitHub account you
contribute from, enter your full legal name, email address, and country, and accept the agreement. When you open a pull
request without a signature on file, an automated check comments with a link to that page, and it turns green on its own
once you have signed. You sign once per CLA version, and it covers every later pull request from the same account. Each
commit's author email must belong to your GitHub account so the check can match your commits to you. How Zentic handles
the details you enter is in the [CLA privacy notice](https://pshield.zenticsoftware.com/cla/privacy).

If your employer has rights to what you write, your employer signs a Corporate CLA first. Write to the address on the
[contact page](https://pshield.zenticsoftware.com/contact/).

Zentic employees and contractors whose contracts already assign their work to Zentic are exempt, and the check passes
for them automatically.

## How pull requests are merged

The GitHub repository is a mirror of the repository Zentic develops in, so pull requests are never merged on GitHub
directly. Once a maintainer has reviewed and approved your pull request and the CLA check is green, it is brought into
Zentic's repository, tested there, and merged. The change then appears on GitHub's `main` with your commits as its
history, and GitHub shows your pull request as merged. This can take a little while after approval.

Pushing new commits after approval needs a new approval before the pull request moves on. If `main` has moved and your
branch no longer applies cleanly, a maintainer will ask you to rebase.

## Licence headers

Every source file starts with an SPDX header naming the copyright holders and the licence:

```go
// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0
```

Use `#` for shell scripts (after the shebang line) and a `/* */` block for CSS.

The CLA leaves you the copyright in your contribution, so the header names you for the parts you wrote. When you change
a file substantially, keep its existing lines and add your own `SPDX-FileCopyrightText` line below them. A new file that
you wrote starts with your own line:

```go
// SPDX-FileCopyrightText: 2026 Your Name
// SPDX-License-Identifier: MPL-2.0
```

Vendor tool profiles in `config/` are the exception inside the pshield tree: they carry
`SPDX-License-Identifier: CC0-1.0`, because users copy and edit them into `/etc/pshield`.

Do not copy code from other projects into pshield unless its licence lets Zentic relicense it commercially (MIT, BSD,
Apache-2.0, and similar). Code under the GPL or another copyleft licence cannot be included.

Files under `www/` are the exception. The website is proprietary, so its files use
`SPDX-License-Identifier: LicenseRef-Zentic-Proprietary` instead. See [www/LICENSE](www/LICENSE).

## Security issues

Do not report a vulnerability in a public issue or pull request. Report it privately instead, as described in
[SECURITY.md](SECURITY.md).

## Before you open a pull request

- `make test` passes. Unit tests run with `-race`.
- `make test-integration` passes if the change touches the launcher, sandbox, proxy, port forwarding, or D-Bus paths.
- `make lint` and `make fmt` are clean.

CI runs `make lint` on each pull request, then `make build` for every architecture with `make test`, the website's type
check and build, and `make test-integration` (`.github/workflows/ci.yml`, which names the golangci-lint and prettier
versions it uses).
