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

Install pshield one of three ways, then set it up.

### Debian or Ubuntu: the apt repository

apt installs pshield and upgrades it with the rest of the system. It checks every package against the repository's
signing key, taken here from this repository.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
wget -qO- https://raw.githubusercontent.com/zentic-software/pshield/main/packaging/pshield-archive-keyring.asc |
  sudo tee /etc/apt/keyrings/pshield.asc >/dev/null

sudo tee /etc/apt/sources.list.d/pshield.sources >/dev/null <<'END'
Types: deb
URIs: https://pshield.zenticsoftware.com/
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/pshield.asc
END

sudo apt update
sudo apt install pshield
```

### Any Linux: a GitHub release

Each [release](https://github.com/zentic-software/pshield/releases) has a `.deb` and a tarball per architecture, with
`SHA256SUMS` and its signature, `SHA256SUMS.sig`. The files are the official downloads byte for byte. Check the
signature against the release key in [packaging/release-signers](packaging/release-signers), then the file against the
checksums:

```bash
VERSION="x.y.z" # the latest release, without the v
FILE="pshield-v${VERSION}-linux-amd64.tar.gz" # or the .deb: FILE="pshield_${VERSION}_amd64.deb"
BASE="https://github.com/zentic-software/pshield/releases/download/v$VERSION"

cd "$(mktemp -d)" # a new, empty directory that only you can read
wget -O "$FILE" "$BASE/$FILE"
wget -O SHA256SUMS "$BASE/SHA256SUMS"
wget -O SHA256SUMS.sig "$BASE/SHA256SUMS.sig"
wget -O release-signers https://raw.githubusercontent.com/zentic-software/pshield/main/packaging/release-signers

ssh-keygen -Y verify -f release-signers -I pshield-release -n file -s SHA256SUMS.sig < SHA256SUMS &&
  sha256sum --ignore-missing -c SHA256SUMS

tar xzf "$FILE" && sudo "./${FILE%.tar.gz}/install.sh" # the .deb instead: sudo apt install "./$FILE"
```

The tarball needs bubblewrap and xdg-dbus-proxy installed first. The `.deb` pulls them in.

### From source

Needs Go and [Zig](https://ziglang.org/download/) on `PATH` (Zig builds the trace library), plus bubblewrap and
xdg-dbus-proxy:

```bash
git clone https://github.com/zentic-software/pshield.git && cd pshield
make build
sudo make install
command make enable
```

### Set up and run

```bash
systemctl --user enable --now pshield-service
pshield aliases install && source ~/.bashrc
sudo pshield pwd allow ~/projects

cd ~/projects/myapp && npm install
journalctl --user -u pshield-service -f
```

See [Installation](https://pshield.zenticsoftware.com/docs/install) for the details of each way and the other
architectures, and the [Quickstart](https://pshield.zenticsoftware.com/docs/quickstart) for a guided first run.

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
