#!/bin/sh
# Prints the release notes of a tag from CHANGELOG.md, for the GitHub
# release page: the section of that version ("## 0.4.0 (...)"). A beta
# (v0.4.0-beta.1) gets its version's section, or "Unreleased" until the
# version is final. Usage: scripts/release-notes.sh v0.4.0 [CHANGELOG.md]
set -eu
tag=${1:?tag}
file=${2:-CHANGELOG.md}
version=${tag#v}
base=${version%%-*}

section() {
	awk -v want="$1" '
		/^## / {
			if (found) exit
			head = $2
			if (head == want) { found = 1; next }
		}
		found { print }
	' "$file"
}

notes=$(section "$base")
if [ -z "$notes" ] && [ "$version" != "$base" ]; then
	notes=$(section Unreleased)
fi
if [ -z "$notes" ]; then
	echo "No section for $base in $file." >&2
	exit 1
fi
printf '%s\n' "$notes" | sed -e '/./,$!d'
case "$version" in
*-*)
	printf '\n---\nThis is a test version (beta). It is in the testing repository only:\n\n'
	printf '```sh\ndnf --enablerepo=mdshield-testing --refresh upgrade mdshield\n```\n'
	;;
*)
	printf '\n---\nUpdate with `dnf upgrade mdshield`, or from the central panel (Check all for updates, Update all). New settings are added to the configuration files automatically.\n'
	;;
esac
