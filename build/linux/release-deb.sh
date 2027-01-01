#!/bin/sh
# release-deb.sh            build the package that the website offers
# release-deb.sh --check    fail if the one it offers is not what this source makes
#
# Both build in the same container image, pinned by its digest and without a
# network, from the files git knows and the crates that Cargo.lock names. So the
# same source gives the same bytes on any machine, and --check can simply compare.
#
# The image is Debian 11 on purpose: a program needs at least the C library it was
# built with, and the package has to run on a server that is a few years old.
#
# Needs docker, and cargo to collect the crates.
set -eu
image=rust@sha256:1e4acf0228e68cd94b5ab7a5e0b1ab48963ed55117d0f3b785fc117ee32adef8 # 1.98, bullseye
oldest_libc=2.31

root="$(cd "$(dirname "$0")/../.." && pwd)"
site="$root/website/public/downloads"
page="$root/website/src/lib/content.ts"
version="$(sh "$root/build/linux/version.sh")"
file="unified-firewall_${version}_amd64.deb"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
wrong() { echo "the package on the website does not match the source: $*" >&2; exit 1; }

if [ "${1:-}" = --check ]; then
    # What needs no build comes first.
    [ -f "$site/$file" ] || wrong "the source is version $version, and there is no $file"
    [ "$(ls "$site" | grep -c '\.deb$')" = 1 ] || wrong "there is more than one package"
    ( cd "$site" && sha256sum -c --quiet "$file.sha256" ) || wrong "$file.sha256"
    sum=$(sha256sum < "$site/$file"); sum=${sum%% *}
    for s in "version: \"$version\"" "file: \"$file\"" "sha256: \"$sum\""; do
        grep -qF "$s" "$page" || wrong "content.ts does not say $s"
    done
fi

echo "==> collecting the source and the crates"
mkdir -p "$work/unified-firewall" "$work/.cargo" "$work/out"
( cd "$root" && git ls-files -co --exclude-standard -- . ':!website' | while read -r f; do
    [ ! -f "$f" ] || echo "$f"; done | tar cf - -T - ) | tar xf - -C "$work/unified-firewall"
( cd "$work/unified-firewall" && cargo vendor -q --locked --versioned-dirs "$work/vendor" >/dev/null )
cat > "$work/.cargo/config.toml" <<'END'
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "/build/vendor"
END

echo "==> building $file"
docker run --rm --network none -v "$work:/build" -w /build/unified-firewall \
    -e OUT_DIR=/build/out -e HOME=/root "$image" \
    sh -c "sh build/linux/build-deb.sh >/build/log 2>&1 && chown -R $(id -u):$(id -g) /build" ||
    { tail -40 "$work/log" >&2; exit 1; }
new="$work/out/$file"

dpkg-deb -x "$new" "$work/tree"
for p in "$work"/tree/usr/bin/ufw*; do
    needs=$(grep -ao 'GLIBC_2\.[0-9]*' "$p" | sed 's/GLIBC_//' | sort -Vu | tail -1)
    [ "$(printf '%s\n%s\n' "$needs" $oldest_libc | sort -V | tail -1)" = $oldest_libc ] ||
        { echo "${p##*/} needs glibc $needs; Debian 11 has $oldest_libc" >&2; exit 1; }
done

if [ "${1:-}" = --check ]; then
    cmp -s "$new" "$site/$file" && { echo "$file is what this source makes"; exit 0; }
    dpkg-deb -R "$new" "$work/a"; dpkg-deb -R "$site/$file" "$work/b"
    diff -rq "$work/a" "$work/b" | sed "s#$work/a#source#; s#$work/b#website#" >&2 || true
    wrong "the files above differ. Build it again: build/linux/release-deb.sh"
fi

rm -f "$site"/unified-firewall_*.deb "$site"/unified-firewall_*.deb.sha256
install -m 0644 "$new" "$site/$file"
( cd "$site" && sha256sum "$file" > "$file.sha256" )
sum=$(cut -d' ' -f1 "$site/$file.sha256")
size=$(awk -v b="$(wc -c < "$site/$file")" 'BEGIN { printf "%.1f MB", b / 1000000 }')
sed -i "/^export const LINUX_DEB = {/,/^};/ {
    s/version: \".*\"/version: \"$version\"/; s/file: \".*\"/file: \"$file\"/
    s/size: \".*\"/size: \"$size\"/; s/sha256: \".*\"/sha256: \"$sum\"/ }" "$page"
echo "$site/$file"
echo "sha256 $sum"
