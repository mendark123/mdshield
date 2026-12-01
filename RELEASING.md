# Releasing MDShield

Releases are built by GitHub Actions; nothing needs to be built locally.

1. Make sure the latest build on `main` is green (**Actions** tab).
2. Update `Version:` and the `%changelog` in `dist/mdshield.spec` if needed,
   and push to `main`.
3. Open **Actions → Build and release → Run workflow**, keep branch `main` and enter the
   version tag:
   - `v0.2.0` for a normal release
   - `v0.2.0-beta.1` (anything with a `-`) for a pre-release
4. After the run finishes, the release with the EL9 and EL10 RPMs appears
   under **Releases**.

Pushing a tag such as `git tag v0.2.0 && git push --tags` triggers the same
release.
