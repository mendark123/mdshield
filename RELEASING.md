# Releasing MDShield

Releases are built, signed and published by GitHub Actions. Nothing is built
locally.

## One-time setup

### 1. Signing key

Packages are signed so servers install only packages that come from you.
Create the key on any Linux machine with `gpg` (a server is fine; the key is
removed from it at the end):

```sh
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-gen-key \
    "MDShield Release Signing <mendark123@users.noreply.github.com>" rsa4096 sign never
gpg --armor --export-secret-keys > /root/mdshield-signing.key
gpg --fingerprint                      # note the fingerprint
cat /root/mdshield-signing.key         # copy everything, BEGIN to END lines included
```

On GitHub, open **Settings → Secrets and variables → Actions → New
repository secret**, name it `RPM_SIGNING_KEY` and paste the key.

Keep one offline copy of `mdshield-signing.key`, for example in a password
manager. GitHub secrets cannot be read back. Then delete it from the machine:

```sh
shred -u /root/mdshield-signing.key; rm -rf "$GNUPGHOME"
```

### 2. GitHub Pages (the dnf repository)

**Settings → Pages → Build and deployment → Source: GitHub Actions.**

The repository is published at `https://mendark123.github.io/mdshield/`:

- `stable/el9`, `stable/el10`: final releases
- `testing/el9`, `testing/el10`: all releases, betas included

## Publishing a release

1. Make sure the latest build on `main` is green (**Actions** tab).
2. Open **Actions → Build and release → Run workflow**, keep branch `main`
   and enter the version tag:
   - `v0.2.0` for a final release (goes to stable and testing)
   - `v0.2.0-beta.1` (anything with a `-`) for a pre-release (testing only)
3. When the run finishes, the release with the signed EL9 and EL10 RPMs is
   under **Releases**, and servers get it with `dnf upgrade`.

Every release needs a new tag: dnf does not reinstall a version a server
already has, even if the package was rebuilt. Servers connected to the
central panel then update from the panel (Check all for updates, Update
all); others with `dnf upgrade mdshield`.

## Release notes

The text of a release on GitHub comes from `CHANGELOG.md`
(`scripts/release-notes.sh`): the section of that version, plus how to
update; GitHub adds the link to the full list of changes below it.

- While working, changes go under `## Unreleased`.
- A beta (`v0.5.0-beta.1`) gets the `## Unreleased` section (or
  `## 0.5.0`, if it already exists), marked as a test version.
- Before the final tag, rename `## Unreleased` to `## 0.5.0 (date)` and add
  the same summary to `%changelog` in `dist/mdshield.spec`.

To preview the text: `sh scripts/release-notes.sh v0.5.0`. The text of a
published release can still be edited on GitHub (Releases, the pencil icon).

The package version comes from the tag: `v0.2.0` becomes `0.2.0-1`, and
`v0.2.0-beta.1` becomes `0.2.0-0.1.beta1`, which dnf sorts before `0.2.0-1`.
Update the default `md_version` and the `%changelog` in
`dist/mdshield.spec` when starting a new version.

Every build, release or not, also signs the packages with a throwaway test
key, builds the repository and installs MDShield from it on a clean
AlmaLinux 9 with signature checking (job `repo-test`). If that job fails,
the release is not published.
