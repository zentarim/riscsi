# syntax=docker/dockerfile:1
# The riscsi Debian package for trixie (ADR-0108). `make deb` runs this with the
# repository as context and writes the .deb to target/debian.
FROM debian:trixie AS build

ARG RUST_TOOLCHAIN
ARG DEB_VERSION
ARG MAN_DATE

ENV DEBIAN_FRONTEND=noninteractive \
	RUSTUP_HOME=/opt/rustup \
	CARGO_HOME=/opt/cargo \
	PATH=/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
		bash-completion \
		binutils \
		ca-certificates \
		curl \
		dpkg-dev \
		gcc \
		libc6-dev \
		python3 \
		python3-pip \
		python3-setuptools \
		python3-wheel \
	&& rm -rf /var/lib/apt/lists/*

# The toolchain pinned in rust-toolchain.toml, without its rust-analyzer.
RUN curl -fsSL -o /tmp/rustup-init \
		https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init \
	&& chmod 755 /tmp/rustup-init \
	&& /tmp/rustup-init -y --no-modify-path --profile minimal \
		--default-toolchain "${RUST_TOOLCHAIN:?}" \
	&& rm /tmp/rustup-init
ENV RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN}

WORKDIR /src
COPY . .

RUN --mount=type=cache,id=riscsi-deb-cargo-registry,target=/opt/cargo/registry \
	--mount=type=cache,id=riscsi-deb-target,target=/src/target \
	DEB_VERSION="${DEB_VERSION:?}" MAN_DATE="${MAN_DATE:?}" packaging/build-deb.sh /out

FROM scratch AS artifact
COPY --from=build /out/ /
