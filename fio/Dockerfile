FROM ubuntu:26.04 AS build

ARG FIO_VERSION=3.41
ARG FIO_SHA256
ARG FIO_DEB_VERSION=3.41-1
ARG LIBISCSI_VERSION=1.20.3
ARG LIBISCSI_SHA256

ENV DEBIAN_FRONTEND=noninteractive \
	DEB_BUILD_MAINT_OPTIONS=hardening=+all \
	FIO_VERSION=${FIO_VERSION} \
	FIO_SHA256=${FIO_SHA256} \
	FIO_DEB_VERSION=${FIO_DEB_VERSION} \
	LIBISCSI_VERSION=${LIBISCSI_VERSION} \
	LIBISCSI_SHA256=${LIBISCSI_SHA256}

# Ubuntu fio Build-Depends, without the doc toolchain (sphinx, python3-sphinx,
# debhelper-compat), plus the autotools that build libiscsi. Ubuntu's
# libiscsi-dev stays out, so --enable-libiscsi can only find that build.
RUN apt-get update && apt-get install -y --no-install-recommends \
		autoconf \
		automake \
		bison \
		build-essential \
		ca-certificates \
		curl \
		dpkg-dev \
		flex \
		libaio-dev \
		libcairo2-dev \
		libglusterfs-dev \
		libgnutls28-dev \
		libibverbs-dev \
		libnbd-dev \
		libnfs-dev \
		libnuma-dev \
		libpmem-dev \
		librbd-dev \
		librdmacm-dev \
		libtool \
		pkg-config \
		zlib1g-dev \
	&& rm -rf /var/lib/apt/lists/*

COPY build-deb.sh /tmp/build-deb.sh
RUN chmod 755 /tmp/build-deb.sh && /tmp/build-deb.sh

FROM scratch AS artifact
ARG FIO_DEB_VERSION=3.41-1
COPY --from=build /out/fio-remote_${FIO_DEB_VERSION}_amd64.deb /fio-remote_${FIO_DEB_VERSION}_amd64.deb
