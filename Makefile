SHELL := /bin/bash
.DEFAULT_GOAL := all

PYTHON := python3.14
CMD_DIR := riscsi-cmd
CMD_SOURCES := $(CMD_DIR)/pyproject.toml $(shell find $(CMD_DIR)/src/riscsi_cmd -name '*.py')
WHEELS := target/wheels
VENV := target/venv
export PYTHONDONTWRITEBYTECODE := 1

CARGO_VALGRIND_VERSION := 2.4.1
# Memcheck flags for `cargo valgrind test` live in .cargo/config.toml.

all: format-check lint unit-test test release

clean:
	cargo clean

debug: target/debug/riscsi-cmd
	cargo build

release: target/release/riscsi-cmd
	cargo build --release

# The shell command as one executable file, beside riscsi-server.
target/%/riscsi-cmd: $(CMD_SOURCES)
	mkdir -p $(@D)
	rm -f $@
	$(PYTHON) -m zipapp $(CMD_DIR)/src -m riscsi_cmd.cli:main -p '/usr/bin/env $(PYTHON)' -o $@

wheel: $(WHEELS)/.built

# The installable command and library. Built outside the venv, so that neither
# the build nor the install needs the network.
$(WHEELS)/.built: $(CMD_SOURCES)
	rm -rf $(WHEELS) $(CMD_DIR)/build
	$(PYTHON) -m pip wheel --no-deps --no-build-isolation --no-index --no-cache-dir --wheel-dir $(WHEELS) ./$(CMD_DIR)
	touch $@

venv: $(VENV)/.installed

$(VENV)/.installed: $(WHEELS)/.built
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install --quiet --no-index --force-reinstall $(WHEELS)/riscsi_cmd-*.whl
	touch $@

python-test: venv
	timeout 180 $(VENV)/bin/python -m unittest discover -s $(CMD_DIR)/tests
	timeout 180 $(VENV)/bin/python -m unittest discover -s load-testing/lib

ensure-cargo-valgrind:
	@if ! cargo valgrind --help >/dev/null 2>&1; then \
		echo "Installing cargo-valgrind $(CARGO_VALGRIND_VERSION) (--locked)..."; \
		cargo install cargo-valgrind --version $(CARGO_VALGRIND_VERSION) --locked; \
	fi

ensure-iscsi-ls:
	@if ! command -v iscsi-ls >/dev/null 2>&1 || [ ! -e /usr/include/iscsi/iscsi.h ]; then \
		echo "iscsi-ls or libiscsi headers missing; attempting to install libiscsi-bin and libiscsi-dev..."; \
		if command -v apt-get >/dev/null 2>&1; then \
			if [ "$$(id -u)" -eq 0 ]; then \
				apt-get install -y libiscsi-bin libiscsi-dev; \
			else \
				sudo apt-get install -y libiscsi-bin libiscsi-dev; \
			fi; \
		else \
			echo "apt-get not available; install libiscsi utilities (Debian/Ubuntu: libiscsi-bin and libiscsi-dev)."; \
			exit 1; \
		fi; \
		if ! command -v iscsi-ls >/dev/null 2>&1 || [ ! -e /usr/include/iscsi/iscsi.h ]; then \
			echo "iscsi-ls or libiscsi headers still missing. Install with: apt-get install libiscsi-bin libiscsi-dev"; \
			exit 1; \
		fi; \
	fi

unit-test: python-test rust-unit-test

rust-unit-test: ensure-cargo-valgrind
	cargo valgrind test

test: ensure-iscsi-ls target/debug/riscsi-cmd
	cargo build -p riscsi-server
	cargo test --workspace --features integration

# Opt-in: overwrites the block device named by RISCSI_TEST_HOST_BLOCK_DEVICE
# (ADR-0098), for example a loop device the user owns, with 512-byte sectors.
host-block-device-test: ensure-iscsi-ls target/debug/riscsi-cmd
	@if [ -z "$$RISCSI_TEST_HOST_BLOCK_DEVICE" ]; then \
		echo "set RISCSI_TEST_HOST_BLOCK_DEVICE to a block device this test may overwrite" >&2; \
		exit 2; \
	fi
	cargo test -p riscsi-blockdev -p riscsi-server host_block_device
	cargo build -p riscsi-server
	cargo test -p riscsi-server --features integration --test normal_session host_block_device

# The root tests: opt-in live tests that need root. Each builds as the
# invoking user, so target/ stays theirs, then boots a fresh virtme-ng guest
# of the host's file system with KVM and runs only its test binary there as
# root, through riscsi-server/tests/root-test-guest.sh, which starts an iscsid
# of the guest's own. Nothing runs through sudo: the kernel modules, devices,
# mounts and iSCSI Sessions they make stay in the guest. ROOT_TEST_KERNEL
# picks the guest kernel: host, the running one, or debian, Debian trixie's
# 6.12 kernel (the minimum, ADR-0050), downloaded once into
# target/kernels/debian. Needs virtme-ng, QEMU, access to /dev/kvm, and Docker
# for debian.
ROOT_TEST_KERNEL ?= host
DEBIAN_KERNEL := target/kernels/debian

ifeq ($(ROOT_TEST_KERNEL),host)
ROOT_TEST_KERNEL_FILES :=
ROOT_TEST_KERNEL_IMAGE :=
else ifeq ($(ROOT_TEST_KERNEL),debian)
ROOT_TEST_KERNEL_FILES := $(DEBIAN_KERNEL)/.unpacked
ROOT_TEST_KERNEL_IMAGE := $$(echo $(DEBIAN_KERNEL)/root/boot/vmlinuz-*)
else
$(error ROOT_TEST_KERNEL must be host or debian, not $(ROOT_TEST_KERNEL))
endif

# The newest 6.12 kernel of trixie, unpacked. Its modules sit under usr/lib,
# and virtme-ng looks for lib/modules beside boot/, hence the lib link.
$(DEBIAN_KERNEL)/.unpacked:
	rm -rf $(DEBIAN_KERNEL)
	mkdir -p $(DEBIAN_KERNEL)/deb
	docker run --rm -v $(CURDIR)/$(DEBIAN_KERNEL)/deb:/out -w /out debian:trixie sh -c '\
		set -e; apt-get update -qq; \
		package=$$(apt-cache depends linux-image-amd64 | \
			sed -n "s/.*Depends: \(linux-image-6\.12\.[^ ]*\)/\1/p" | head -n 1); \
		[ -n "$$package" ] || { echo "no 6.12 kernel in trixie" >&2; exit 1; }; \
		apt-get download -qq -o APT::Sandbox::User=root "$$package"; \
		chown $(shell id -u):$(shell id -g) *.deb'
	dpkg -x $(DEBIAN_KERNEL)/deb/*.deb $(DEBIAN_KERNEL)/root
	ln -s usr/lib $(DEBIAN_KERNEL)/root/lib
	rm -rf $(DEBIAN_KERNEL)/deb
	touch $@

# $(1): the opt-in variable of the test. $(2): the arguments of the
# normal_session test binary.
define run_root_test
	cargo build -p riscsi-server
	cargo test -p riscsi-server --features integration --test normal_session --no-run
	@bin=$$(cargo test -p riscsi-server --features integration --test normal_session \
		--no-run --color never 2>&1 | sed -n 's/.*Executable tests\/normal_session.rs (\(.*\))$$/\1/p'); \
	if [ -z "$$bin" ]; then echo "normal_session test binary not found" >&2; exit 1; fi; \
	vng --run $(ROOT_TEST_KERNEL_IMAGE) --user root --cpus 4 --memory 2G \
		--disable-microvm --cwd $(CURDIR) \
		--exec "riscsi-server/tests/root-test-guest.sh $(1) $$bin $(2)"
endef

root-test: kernel-initiator-test host-block-device-removal-test \
	filesystem-shutdown-test writeback-error-test

# Root test: logs the kernel's open-iscsi initiator in to live Targets and
# runs every kernel_initiator_* test, one at a time: a format with sg_format,
# ext4 through a Logout and a new login, and ext4 through LU and Target resets
# and a Session reinstatement (ADR-0009). Needs open-iscsi, sg3-utils,
# e2fsprogs, nftables and iproute2. It cuts a loopback Connection with an
# nftables table named riscsi_kernel_test.
kernel-initiator-test: target/debug/riscsi-cmd $(ROOT_TEST_KERNEL_FILES)
	$(call run_root_test,RISCSI_TEST_KERNEL_INITIATOR,kernel_initiator_ --test-threads=1 --nocapture)

# Root test: loads scsi_debug, puts a Host Block Device on its disk and
# deletes the disk under live Sessions (ADR-0109).
host-block-device-removal-test: target/debug/riscsi-cmd $(ROOT_TEST_KERNEL_FILES)
	$(call run_root_test,RISCSI_TEST_SCSI_DEBUG,--exact a_removed_host_block_device_is_a_lost_medium --nocapture)

# Root test: mounts XFS on loop devices, puts a Raw File, a QCOW2 Overlay and
# a Backing file on them and shuts them down under live Sessions (ADR-0109).
# Needs mkfs.xfs and xfs_io.
filesystem-shutdown-test: target/debug/riscsi-cmd $(ROOT_TEST_KERNEL_FILES)
	$(call run_root_test,RISCSI_TEST_FS_SHUTDOWN,--exact a_file_on_a_shut_down_filesystem_is_a_lost_medium --nocapture)

# Root test: puts a device-mapper volume on a loop device, serves it as a
# buffered Host Block Device on two Targets and makes its writes fail, so a
# writeback error reaches every I_T_L Nexus (ADR-0124). Needs dmsetup.
writeback-error-test: target/debug/riscsi-cmd $(ROOT_TEST_KERNEL_FILES)
	$(call run_root_test,RISCSI_TEST_WRITEBACK_ERROR,--exact a_writeback_error_reaches_every_itl_nexus --nocapture)

# The riscsi-server(8), riscsi-cmd(8) and riscsi.toml(5) pages, dated by
# HEAD's commit.
MAN_DIR := target/man

man:
	date=$$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d); \
	version=$$(sed -n 's/^version = "\(.*\)"$$/\1/p' Cargo.toml); \
	PYTHON=$(PYTHON) packaging/build-man.sh $(MAN_DIR) "$$date" "$$version"

# The riscsi-cmd bash completion script, rendered from its parser.
COMPLETION_DIR := target/completion

completion:
	PYTHON=$(PYTHON) packaging/build-completion.sh $(COMPLETION_DIR)

# The riscsi Debian package for trixie (ADR-0108), built in Docker and written
# to target/debian. It runs the Python unit tests, but no lint or Rust tests.
DEB_DIR := target/debian
RUST_TOOLCHAIN := $(shell sed -n 's/^channel = "\(.*\)"$$/\1/p' rust-toolchain.toml)
# Expanded only by the targets that use them.
DEB_BASE = $(shell sed -n 's/^version = "\(.*\)"$$/\1/p' Cargo.toml)
DEB_STAMP = $(shell TZ=UTC git log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S)
DEB_VERSION = $(DEB_BASE)+git$(DEB_STAMP).$(shell git rev-parse --short HEAD)
DEB_FILE = riscsi_$(DEB_VERSION)_amd64.deb

deb:
	@if [ -n "$$(git status --porcelain --untracked-files=no)" ]; then \
		echo "warning: the package holds uncommitted changes, but its version names HEAD" >&2; \
	fi
	DOCKER_BUILDKIT=1 docker build --platform linux/amd64 \
		-f packaging/Dockerfile \
		--build-arg RUST_TOOLCHAIN=$(RUST_TOOLCHAIN) \
		--build-arg DEB_VERSION="$(DEB_VERSION)" \
		--build-arg MAN_DATE="$(shell TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d)" \
		--output type=local,dest=$(CURDIR)/$(DEB_DIR) \
		.
	docker run --rm -v $(CURDIR)/$(DEB_DIR):/out debian:trixie \
		chown $(shell id -u):$(shell id -g) "/out/$(DEB_FILE)"
	@echo "$(DEB_DIR)/$(DEB_FILE)"

# Installs the package of `make deb` in a clean trixie container, runs both
# commands and purges it (ADR-0108). No systemd runs there, so the service is
# not started.
deb-test: deb
	docker run --rm --platform linux/amd64 \
		-v $(CURDIR)/$(DEB_DIR):/deb:ro \
		-v $(CURDIR)/packaging/test-deb.sh:/test-deb.sh:ro \
		debian:trixie /test-deb.sh "/deb/$(DEB_FILE)"

lint:
	cargo clippy --workspace --all-targets --features integration -- -D warnings

format:
	cargo fmt

format-check:
	cargo fmt --check

# fio 3.41 with Ubuntu 26.04's engines plus libiscsi, which is linked in from
# its own release because Ubuntu's cannot turn on a Data-Digest. Opt-in: not part
# of `all`, and this target only writes the .deb (it does not install it).
FIO_VERSION := 3.41
FIO_SHA256 := a40b45112005e30a67bab6be4860b198c35104a628b6ec4d15720d62b5d1bab9
FIO_DEB_VERSION := 3.41-3
LIBISCSI_VERSION := 1.20.3
LIBISCSI_SHA256 := 212f6e1fd8e7ddb4b02208aafc6de600f6f330f40359babeefdd83b0c79d47a1
FIO_DIR := fio
FIO_REMOTE_DEB := $(FIO_DIR)/fio-remote_$(FIO_DEB_VERSION)_amd64.deb

build-fio:
	DOCKER_BUILDKIT=1 docker build --platform linux/amd64 \
		-f $(FIO_DIR)/Dockerfile \
		--build-arg FIO_VERSION=$(FIO_VERSION) \
		--build-arg FIO_SHA256=$(FIO_SHA256) \
		--build-arg FIO_DEB_VERSION=$(FIO_DEB_VERSION) \
		--build-arg LIBISCSI_VERSION=$(LIBISCSI_VERSION) \
		--build-arg LIBISCSI_SHA256=$(LIBISCSI_SHA256) \
		--output type=local,dest=$(CURDIR)/$(FIO_DIR) \
		$(FIO_DIR)
	test -f $(CURDIR)/$(FIO_REMOTE_DEB)
	# The local exporter writes the .deb as root. Hand it back to the caller.
	docker run --rm -v $(CURDIR)/$(FIO_DIR):/out ubuntu:26.04 \
		chown $(shell id -u):$(shell id -g) /out/$(notdir $(FIO_REMOTE_DEB))
