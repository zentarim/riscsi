#!/bin/bash
# Build fio-remote from the pinned upstream tarballs. Invoked inside the image.
set -euo pipefail

: "${FIO_VERSION:?}"
: "${FIO_SHA256:?}"
: "${FIO_DEB_VERSION:?}"
: "${LIBISCSI_VERSION:?}"
: "${LIBISCSI_SHA256:?}"

export DEB_BUILD_MAINT_OPTIONS=hardening=+all
eval "$(dpkg-buildflags --export=sh)"

# Ubuntu's libiscsi 1.20.0 cannot turn on a Data-Digest, so link this release in.
libiscsi_src=/tmp/libiscsi-src
libiscsi_prefix=/tmp/libiscsi-root
mkdir -p "$libiscsi_src"
cd "$libiscsi_src"
curl -fsSL -o libiscsi.tar.gz \
	"https://github.com/sahlberg/libiscsi/archive/refs/tags/${LIBISCSI_VERSION}.tar.gz"
echo "${LIBISCSI_SHA256}  libiscsi.tar.gz" | sha256sum -c -
tar -xzf libiscsi.tar.gz
cd "libiscsi-${LIBISCSI_VERSION}"
./autogen.sh
./configure --prefix="$libiscsi_prefix" --disable-shared --enable-static --disable-werror \
	--with-gnutls --disable-test-tool --disable-tests --disable-examples
make -j"$(nproc)"
make install
# libiscsi.pc names none of the libraries that the static archive needs.
libiscsi_pc="$libiscsi_prefix/lib/pkgconfig/libiscsi.pc"
sed -i 's/^\(Libs: .*-liscsi\)$/\1 -lgnutls -libverbs -lrdmacm/' "$libiscsi_pc"
export PKG_CONFIG_PATH="$libiscsi_prefix/lib/pkgconfig"
if [[ "$(pkg-config --modversion libiscsi)" != "$LIBISCSI_VERSION" ||
	"$(pkg-config --libs libiscsi)" != *-lrdmacm* ]]; then
	echo "pkg-config does not describe the static libiscsi ${LIBISCSI_VERSION}" >&2
	exit 1
fi

workdir=/tmp/fio-src
mkdir -p "$workdir"
cd "$workdir"

curl -fsSL -o fio.tar.gz \
	"http://archive.ubuntu.com/ubuntu/pool/universe/f/fio/fio_${FIO_VERSION}.orig.tar.gz"
echo "${FIO_SHA256}  fio.tar.gz" | sha256sum -c -
tar -xzf fio.tar.gz
cd "fio-${FIO_VERSION}"

# The libiscsi engine passes a byte count as the SYNCHRONIZE CACHE(16) block
# count, which SBC refuses with LBA OUT OF RANGE. Zero blocks means to the end.
sync_arguments() {
	grep -A1 -F 'scsi_cdb_synchronizecache16(' engines/libiscsi.c | sed -n '2s/^[[:space:]]*//p'
}
if [[ "$(grep -cF 'scsi_cdb_synchronizecache16(' engines/libiscsi.c)" -ne 1 ||
	"$(sync_arguments)" != '0, iscsi_lun->num_blocks * iscsi_lun->block_size, 0, 0);' ]]; then
	echo "engines/libiscsi.c no longer has the SYNCHRONIZE CACHE(16) call to patch" >&2
	exit 1
fi
sed -i '/scsi_cdb_synchronizecache16($/{n;s/iscsi_lun->num_blocks \* iscsi_lun->block_size/0/}' \
	engines/libiscsi.c
if [[ "$(sync_arguments)" != '0, 0, 0, 0);' ]]; then
	echo "patching the SYNCHRONIZE CACHE(16) call in engines/libiscsi.c failed" >&2
	exit 1
fi

# The libiscsi engine parses the URL without its context, so libiscsi drops the
# URL's options, such as data_digest. Parse it with the context instead.
patch -p1 --fuzz=0 <<'EOF'
--- a/engines/libiscsi.c
+++ b/engines/libiscsi.c
@@ -72,13 +72,6 @@
 
 	iscsi_lun->iscsi_info = iscsi_info;
 
-	iscsi_lun->url = iscsi_parse_full_url(NULL, f->file_name);
-	if (iscsi_lun->url == NULL) {
-		log_err("iscsi: failed to parse url: %s\n", f->file_name);
-		ret = EINVAL;
-		goto out;
-	}
-
 	iscsi_lun->iscsi = iscsi_create_context(initiator);
 	if (iscsi_lun->iscsi == NULL) {
 		log_err("iscsi: failed to create iscsi context.\n");
@@ -86,6 +79,14 @@
 		goto out;
 	}
 
+	iscsi_lun->url = iscsi_parse_full_url(iscsi_lun->iscsi, f->file_name);
+	if (iscsi_lun->url == NULL) {
+		log_err("iscsi: failed to parse url: %s: %s\n", f->file_name,
+			iscsi_get_error(iscsi_lun->iscsi));
+		ret = EINVAL;
+		goto out;
+	}
+
 	if (iscsi_set_targetname(iscsi_lun->iscsi, iscsi_lun->url->target)) {
 		log_err("iscsi: failed to set target name.\n");
 		ret = EINVAL;
EOF

./configure --disable-native --prefix=/usr/local --enable-libnbd --enable-libiscsi

if ! grep -q '^CONFIG_LIBISCSI=' config-host.mak; then
	echo "configure left libiscsi off (it exits successfully when the library is missing)" >&2
	exit 1
fi

make -j"$(nproc)"

required=(
	libpmem
	dev-dax
	rbd
	rados
	rdma
	libaio
	nbd
	io_uring
	io_uring_cmd
	sg
	mtd
	gfapi
	gfapi_async
	splice
	e4defrag
	falloc
	posixaio
	nfs
	libiscsi
)
mapfile -t have < <(./fio --enghelp | sed -n 's/^[[:space:]]*//p')
missing=()
for eng in "${required[@]}"; do
	found=0
	for got in "${have[@]}"; do
		if [[ "$got" == "$eng" ]]; then
			found=1
			break
		fi
	done
	if [[ "$found" -eq 0 ]]; then
		missing+=("$eng")
	fi
done
if [[ ${#missing[@]} -gt 0 ]]; then
	echo "fio --enghelp is missing: ${missing[*]}" >&2
	./fio --enghelp >&2
	exit 1
fi

stage=/tmp/fio-stage
rm -rf "$stage"
make install DESTDIR="$stage"

pkg=/tmp/fio-remote-root
rm -rf "$pkg"
mkdir -p "$pkg/usr/local/bin" "$pkg/usr/local/share/man/man1" "$pkg/DEBIAN"
install -m 755 "$stage/usr/local/bin/fio" "$pkg/usr/local/bin/fio"
install -m 644 "$stage/usr/local/share/man/man1/fio.1" "$pkg/usr/local/share/man/man1/fio.1"

depdir=/tmp/fio-shlibdeps
rm -rf "$depdir"
mkdir -p "$depdir/debian"
cat > "$depdir/debian/control" <<'EOF'
Source: fio-remote
Maintainer: riscsi <riscsi@localhost>

Package: fio-remote
Architecture: amd64
Description: flexible I/O tester with libiscsi
 placeholder
EOF
depends=$(cd "$depdir" && dpkg-shlibdeps -O "$pkg/usr/local/bin/fio" | sed -n 's/^shlibs:Depends=//p')
if [[ -z "$depends" || "$depends" == *libiscsi* ]]; then
	echo "dpkg-shlibdeps Depends must not name libiscsi, which is linked in: ${depends:-<empty>}" >&2
	exit 1
fi

cat > "$pkg/DEBIAN/control" <<EOF
Package: fio-remote
Version: ${FIO_DEB_VERSION}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: riscsi <riscsi@localhost>
Depends: ${depends}
Description: flexible I/O tester with libiscsi
 fio ${FIO_VERSION} built with Ubuntu's engine set plus the libiscsi engine.
 libiscsi ${LIBISCSI_VERSION} is linked in, and the engine applies the options of the URL,
 such as ?data_digest=crc32c.
 Its libiscsi engine syncs the whole medium with a SYNCHRONIZE CACHE(16) of 0 blocks.
 Installs /usr/local/bin/fio, which precedes /usr/bin/fio on a normal PATH.
EOF

mkdir -p /out
dpkg-deb --root-owner-group --build "$pkg" "/out/fio-remote_${FIO_DEB_VERSION}_amd64.deb"
