# Security policy

pshield is a security boundary, so a flaw in it can expose what it is meant to contain. Report one privately, and do not
open a public issue, pull request, or discussion about it.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/zentic-software/pshield/security/advisories/new)**. Without a GitHub
account, email the security address on
[pshield.zenticsoftware.com/contact](https://pshield.zenticsoftware.com/contact/). Include:

- the output of `pshield version`, the distribution, and the kernel and bubblewrap versions
- the tool profile and, if one applies, the workspace's `.pshield/config.yaml`
- the command you ran and what it reached that the policy does not grant
- the relevant `pshield-service` journal lines (`journalctl --user -u pshield-service`)
- a proof of concept, if you have one

A report receives an acknowledgement within 3 business days. Zentic then confirms the issue, agrees a disclosure date
with the reporter, and publishes the fix and an advisory together. Coordinated disclosure happens within 90 days of the
report, or earlier once a fix is released.

## Supported versions

Security fixes ship in a new release of the latest version. Older releases receive no backports, so upgrade to the
latest release to receive them.

## What counts as a vulnerability

Anything that lets a sandboxed tool reach a host, path, environment variable, or D-Bus name that its policy does not
grant, or lets it change the policy that governs it or a later run. Some examples:

- a connection that `pshield-service` allows although no `network.allow` entry matches it
- a connection to a forbidden destination such as loopback or `169.254.169.254`
- a write to a registered workspace's `.pshield/` directory or to the shim directory from inside a sandbox
- a forged, replayed, or leaked run token, or a token that outlives its run
- a command hook or workspace action that runs without root's approval, or runs code other than the approved code

These are outside the threat model and are not vulnerabilities in pshield (see
[Threat model](https://pshield.zenticsoftware.com/docs/concepts/threat-model)):

- a kernel, user-namespace, or bubblewrap escape (report it to that project)
- a compromised registry or package served from a host the policy allows
- a policy that grants too much, such as `environment.allow: ["*"]` or `$HOME` mounted read-write
- covert channels, side channels, and resource exhaustion

A shipped profile in `config/` that is wider than its tool needs is worth reporting too. It is a judgement call rather
than a flaw in the enforcement, so a public issue suits it.
