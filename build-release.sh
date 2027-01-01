#!/bin/sh
# Builds dist/fwcore-VERSION.tar.gz: the package, the installer and the guides, to install the firewall on another machine.
set -eu
cd "$(dirname "$0")"
version=$(PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -c "import fwcore; print(fwcore.__version__)")
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH
sh build-deb.sh >/dev/null
name=fwcore-$(echo "$version" | tr '~' '-')
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir "$root/$name"
cp "dist/fwcore_${version}_all.deb" packaging/install.sh "$root/$name/"
cp docs/install-from-scratch.md "$root/$name/INSTALL.md"
cp docs/admin-guide.md "$root/$name/ADMIN-GUIDE.md"
mkdir "$root/$name/images"
cp docs/images/search.png "$root/$name/images/"  # the picture in the guide
(cd "$root/$name" && sha256sum ./*.deb install.sh ./*.md > SHA256SUMS)
tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@$SOURCE_DATE_EPOCH" -C "$root" -cf - "$name" | gzip -n9 > "dist/$name.tar.gz"
# What the page Updates of every firewall reads: put it into the folder download/ on main together with the archive.
printf '{"version": "%s", "file": "%s.tar.gz", "sha256": "%s"}\n' "$version" "$name" "$(sha256sum "dist/$name.tar.gz" | cut -d' ' -f1)" > dist/latest.json
echo "dist/$name.tar.gz"
