#!/bin/bash
# Builds the dnf repository site from the signed RPMs attached to GitHub
# releases. Used by the "repo" job of the workflow.
#   stable/  final releases only        testing/  all releases, betas included
# With LOCAL_RPMS=<dir>, packages are taken from that directory instead
# (used by CI to test the repository before anything is published).
set -euo pipefail
OUT=${1:-site}
REPO=${GITHUB_REPOSITORY:-mendark123/mdshield}
OWNER=${REPO%%/*}
NAME=${REPO##*/}
WORK=$(mktemp -d)
mkdir -p "$OUT"

if [ -n "${LOCAL_RPMS:-}" ]; then
  echo "local false" > "$WORK/releases"
else
  gh release list -R "$REPO" --limit 200 --json tagName,isPrerelease,isDraft \
    -q '.[] | select(.isDraft | not) | "\(.tagName) \(.isPrerelease)"' > "$WORK/releases"
fi

while read -r tag pre; do
  mkdir -p "$WORK/$tag"
  if [ -n "${LOCAL_RPMS:-}" ]; then
    cp "$LOCAL_RPMS"/*.rpm "$WORK/$tag/"
  else
    gh release download "$tag" -R "$REPO" -p '*.rpm' -D "$WORK/$tag" || continue
  fi
  for rpm in "$WORK/$tag"/*.rpm; do
    [ -e "$rpm" ] || continue
    sig=$(rpm -qp --nosignature --qf '%{RSAHEADER:pgpsig}' "$rpm" 2>/dev/null || echo "(none)")
    if [ "$sig" = "(none)" ]; then
      echo "skipping unsigned $(basename "$rpm")"
      continue
    fi
    case "$rpm" in
      *.el9.*) el=el9 ;;
      *.el10.*) el=el10 ;;
      *) continue ;;
    esac
    channels="testing"
    [ "$pre" = "false" ] && channels="stable testing"
    for ch in $channels; do
      mkdir -p "$OUT/$ch/$el"
      cp "$rpm" "$OUT/$ch/$el/"
    done
  done
done < "$WORK/releases"

for d in "$OUT"/stable/el9 "$OUT"/stable/el10 "$OUT"/testing/el9 "$OUT"/testing/el10; do
  mkdir -p "$d"
  createrepo_c --quiet "$d"
done

export GNUPGHOME="$WORK/gnupg"
mkdir -m 700 "$GNUPGHOME"
echo "$RPM_SIGNING_KEY" | gpg --batch --quiet --import
gpg --batch --armor --export > "$OUT/RPM-GPG-KEY-mdshield"
FPR=$(gpg --batch --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')
sed "s#https://mendark123.github.io/mdshield#https://$OWNER.github.io/$NAME#" dist/mdshield.repo > "$OUT/mdshield.repo"

cat > "$OUT/index.html" <<HTML
<!doctype html><html lang="en"><meta charset="utf-8"><title>MDShield packages</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem;color:#17202b}code,pre{font-family:ui-monospace,monospace}pre{background:#edf0f3;padding:1rem;overflow-x:auto}</style>
<h1>MDShield dnf repository</h1>
<p>Signed packages for EL9 and EL10. The MDShield package installs this repository for you;
to add it by hand:</p>
<pre>curl -o /etc/yum.repos.d/mdshield.repo https://$OWNER.github.io/$NAME/mdshield.repo
dnf install mdshield</pre>
<p>Betas are in the <code>mdshield-testing</code> repository: <code>dnf --enablerepo=mdshield-testing upgrade mdshield</code></p>
<p>Signing key fingerprint: <code>$FPR</code> (<a href="RPM-GPG-KEY-mdshield">key</a>)</p>
<p><a href="https://github.com/$REPO">Source code and documentation</a></p>
</html>
HTML
find "$OUT" -name '*.rpm' | sort
