#!/bin/bash
# Build the riscsi .deb into the directory named by $1 (ADR-0108). Runs inside
# packaging/Dockerfile, from the repository root, with DEB_VERSION and
# MAN_DATE set.
set -euo pipefail

: "${DEB_VERSION:?}"
: "${MAN_DATE:?}"
out=${1:?}

# The Python floor is the target's python3, which nothing else tests.
PYTHONPATH=riscsi-cmd/src PYTHONDONTWRITEBYTECODE=1 \
	timeout 120 python3 -m unittest discover -s riscsi-cmd/tests

cargo build --release --locked -p riscsi-server

man=/tmp/riscsi-man
packaging/build-man.sh "$man" "$MAN_DATE" "$DEB_VERSION"

completion=/tmp/riscsi-completion
packaging/build-completion.sh "$completion"

wheels=/tmp/riscsi-wheels
rm -rf "$wheels" riscsi-cmd/build
python3 -m pip wheel --no-deps --no-build-isolation --no-index --no-cache-dir \
	--wheel-dir "$wheels" ./riscsi-cmd

pkg=/tmp/riscsi-root
rm -rf "$pkg"
install -d "$pkg/DEBIAN" "$pkg/usr/lib/python3/dist-packages"
# Config documents there may hold CHAP secrets.
install -d -m 700 "$pkg/etc/riscsi"
install -D -m 755 target/release/riscsi-server "$pkg/usr/sbin/riscsi-server"
strip --strip-unneeded "$pkg/usr/sbin/riscsi-server"
install -D -m 755 packaging/riscsi-cmd "$pkg/usr/bin/riscsi-cmd"
install -D -m 644 packaging/riscsi-server.service \
	"$pkg/usr/lib/systemd/system/riscsi-server.service"
install -D -m 644 packaging/riscsi.sysusers "$pkg/usr/lib/sysusers.d/riscsi.conf"
install -d "$pkg/usr/share/man/man5" "$pkg/usr/share/man/man8"
for page in riscsi-server.8 riscsi-cmd.8 riscsi.toml.5; do
	section=man${page##*.}
	gzip -9n <"$man/$page" >"$pkg/usr/share/man/$section/$page.gz"
	chmod 644 "$pkg/usr/share/man/$section/$page.gz"
done
install -D -m 644 "$completion/riscsi-cmd" \
	"$pkg/usr/share/bash-completion/completions/riscsi-cmd"

# The wheel's files, less RECORD, so that pip leaves dpkg's files alone.
python3 -m zipfile -e "$wheels"/riscsi_cmd-*.whl "$pkg/usr/lib/python3/dist-packages"
rm "$pkg"/usr/lib/python3/dist-packages/riscsi_cmd-*.dist-info/RECORD
find "$pkg/usr/lib/python3" -type d -exec chmod 755 {} +
find "$pkg/usr/lib/python3" -type f -exec chmod 644 {} +

doc="$pkg/usr/share/doc/riscsi"
install -d "$doc"
{
	echo "riscsi is distributed under the GNU General Public License, version 3 or"
	echo "any later version. The text of version 3 follows."
	echo
	cat LICENSE
} >"$doc/copyright"
install -m 644 README.md "$doc/README.md"

for script in postinst prerm postrm; do
	install -m 755 "packaging/$script" "$pkg/DEBIAN/$script"
done

depdir=/tmp/riscsi-shlibdeps
rm -rf "$depdir"
mkdir -p "$depdir/debian"
cat >"$depdir/debian/control" <<'EOF'
Source: riscsi
Maintainer: Konstantin Nigmatullin <rangolit@gmail.com>

Package: riscsi
Architecture: amd64
Description: placeholder
 placeholder
EOF
shlibs=$(cd "$depdir" && dpkg-shlibdeps -O "$pkg/usr/sbin/riscsi-server" |
	sed -n 's/^shlibs:Depends=//p')
if [[ -z "$shlibs" || "$shlibs" != *libc6* ]]; then
	echo "dpkg-shlibdeps found no libc6 dependency: ${shlibs:-<empty>}" >&2
	exit 1
fi

installed_size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
cat >"$pkg/DEBIAN/control" <<EOF
Package: riscsi
Version: ${DEB_VERSION}
Section: net
Priority: optional
Architecture: amd64
Maintainer: Konstantin Nigmatullin <rangolit@gmail.com>
Installed-Size: ${installed_size}
Depends: ${shlibs}, python3 (>= 3.13), systemd-sysusers
Description: userspace iSCSI target for Linux on io_uring
 riscsi-server exports Raw File and QCOW2 images and host block devices as
 iSCSI logical units, and riscsi-cmd configures it over its control socket.
 The riscsi-server service runs as the riscsi user and merges the Config
 documents in /etc/riscsi when it starts. It is installed disabled.
 .
 riscsi is under development and is not ready for production use.
EOF

mkdir -p "$out"
dpkg-deb --root-owner-group --build "$pkg" "$out/riscsi_${DEB_VERSION}_amd64.deb"
