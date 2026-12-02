<img src="www/public/favicon.svg" alt="pshield logo" width="72">

# pshield

### Effortless sandboxing for developer tools and AI agents

[![CI](https://github.com/zentic-software/pshield/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/zentic-software/pshield/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Release](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fpshield.zenticsoftware.com%2Freleases%2Flatest.json&query=%24.version&label=release&color=blue)](https://pshield.zenticsoftware.com/download/)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)

**Documentation: [pshield.zenticsoftware.com](https://pshield.zenticsoftware.com/docs)**

pshield runs package managers, build tools, IDEs, and AI agents inside a bubblewrap sandbox built from one YAML file per
tool. The file lists the paths, hosts, and credentials the tool may use, and can hand it a scoped credential where it
expects your real one.

**[Get started](https://pshield.zenticsoftware.com/docs/quickstart)** ·
**[Download](https://pshield.zenticsoftware.com/download/)**

## Quick start

Download the package for your architecture from
[pshield.zenticsoftware.com/download](https://pshield.zenticsoftware.com/download/), then:

```bash
sudo apt install ./pshield_*_amd64.deb
systemctl --user start pshield-service
pshield aliases install && source ~/.bashrc
sudo pshield pwd allow ~/projects

cd ~/projects/myapp && npm install
journalctl --user -u pshield-service -f
```

See [Installation](https://pshield.zenticsoftware.com/docs/install) for prerequisites, the tarball, and building from
source, and the [Quickstart](https://pshield.zenticsoftware.com/docs/quickstart) for a guided first run.

## Contributing

This GitHub repository is a mirror of the repository Zentic develops in, kept in sync by
[Copybara](https://github.com/google/copybara), so pull requests are never merged on GitHub directly. Once you have
signed the [CLA](https://pshield.zenticsoftware.com/cla) and a maintainer has approved your pull request, it is imported
into Zentic's repository, tested, and merged. The change then appears on `main` with your commits as its history, and
GitHub shows your pull request as merged.

See [CONTRIBUTING.md](CONTRIBUTING.md) for details, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MPL-2.0](LICENSE).

Vendor profiles in [config/](config/) are CC0 1.0.

The website under `www/` is proprietary to Zentic Software Inc.

Commercial licences and support: [pshield.zenticsoftware.com/contact](https://pshield.zenticsoftware.com/contact/).
