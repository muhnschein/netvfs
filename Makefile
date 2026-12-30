# SPDX-License-Identifier: LGPL-2.1-or-later

QMAKE ?= $(shell command -v qmake-qt5 || command -v qmake)
JOBS ?= $(shell getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
QMAKE_ARGS ?=

ifeq ($(SANITIZE),1)
BUILD ?= build-asan
QMAKE_ARGS += NETVFS_SANITIZE=1
NEXTEST_ARGS = --test-threads num-cpus
export LSAN_OPTIONS := suppressions=$(CURDIR)/tools/sanitizer/lsan.supp:print_suppressions=0
else ifeq ($(COVERAGE),1)
BUILD ?= build-coverage
QMAKE_ARGS += NETVFS_COVERAGE=1
else
BUILD ?= build
endif

BUILD_DIR := $(abspath $(BUILD))
HOST_BUTEO ?= 1
ifeq ($(HOST_BUTEO),1)
QMAKE_ARGS += NETVFS_HOST_BUTEO=$(BUILD_DIR)/host-buteo
endif
TEST_ENV = QT_QPA_PLATFORM=offscreen

LUPDATE ?= $(shell $(QMAKE) -query QT_INSTALL_BINS)/lupdate

CARGO ?= cargo
NEXTEST_PROFILE ?= default
RUST_FEATURES = --features netvfs-accounts/probe,netvfs-bridge/testing,netvfs-bridge/test-bins,netvfs-backend/testing
RUST_MSRV = $(shell sed -n -e 's/^rust-version = "\([0-9]*\.[0-9]*\)"/\1.0/p' \
    -e 's/^rust-version = "\([0-9]*\.[0-9]*\.[0-9]*\)"/\1/p' rust/Cargo.toml)
ifeq ($(COVERAGE),1)
RUST_COVERAGE_DIR := $(BUILD_DIR)/rust-coverage
RUST_PROFILE_FILE := LLVM_PROFILE_FILE=$(RUST_COVERAGE_DIR)/%p-%m.profraw
TEST_ENV += $(RUST_PROFILE_FILE)
RUST_ENV = RUSTFLAGS="-C instrument-coverage" NETVFS_RUST_COVERAGE_DIR=$(RUST_COVERAGE_DIR) \
    CARGO_TARGET_DIR=$(BUILD_DIR)/rust-test-target $(RUST_PROFILE_FILE)
else
RUST_ENV =
endif

.PHONY: all host-buteo configure check check-comments check-waits check-changelog check-shell check-rust check-rust-ffi check-unit check-interop check-packaging \
    translations coverage clean distclean

all: configure
	$(MAKE) -C $(BUILD_DIR) $(if $(findstring -j,$(MAKEFLAGS)),,-j$(JOBS))

host-buteo:
ifeq ($(HOST_BUTEO),1)
	./vendor/host/build-host-buteo.sh $(BUILD_DIR)/host-buteo
endif

configure: host-buteo
	mkdir -p $(BUILD_DIR)
	cd $(BUILD_DIR) && $(QMAKE) -r $(CURDIR)/netvfs.pro $(QMAKE_ARGS)

check: check-comments check-waits check-changelog check-shell check-rust check-unit check-rust-ffi check-interop

translations:
	$(LUPDATE) -silent -locations none -no-obsolete src/qml accounts/ui src/bridge/ffi -ts translations/netvfs-*.ts

check-comments:
	python3 tools/no_comments_test.py
	python3 tools/no_comments.py

check-waits:
	python3 tools/test_waits_test.py
	python3 tools/test_waits.py

check-changelog:
	python3 tools/changelog_test.py
	python3 tools/changelog.py --check

check-shell:
	@if command -v shellcheck >/dev/null 2>&1; then \
		git grep -lE '^#!/(usr/)?bin/(env )?(ba)?sh' -- ':!vendor' | xargs shellcheck; \
	elif [ -n "$$GITHUB_ACTIONS" ]; then \
		echo "check-shell: FAIL (shellcheck not installed)"; exit 1; \
	else \
		echo "check-shell: SKIP (shellcheck not installed)"; \
	fi

check-rust:
	./tools/ci/check-lockfile.sh rust/Cargo.lock
	./tools/ci/check-crypto-fence.sh
	cd rust && $(CARGO) fmt --all -- --check
	cd rust && $(CARGO) clippy --locked --workspace --all-targets $(RUST_FEATURES) -- -D warnings
	cd rust && RUSTDOCFLAGS="-D warnings" $(CARGO) doc --locked --workspace --no-deps $(RUST_FEATURES)
	cd rust && $(RUST_ENV) $(CARGO) nextest run --locked --workspace $(RUST_FEATURES) --profile $(NEXTEST_PROFILE) $(NEXTEST_ARGS)
	cd rust && $(RUST_ENV) $(CARGO) test --locked --workspace --doc $(RUST_FEATURES)
	cd rust && $(CARGO) +$(RUST_MSRV) check --locked --workspace --all-targets $(RUST_FEATURES)

FFI_TEST_ENV = NETVFS_BRIDGE_FFI=$(BUILD_DIR)/lib/netvfs/libnetvfs-bridge-ffi.so \
    NETVFS_BRIDGE_FFI_FAKE=$(BUILD_DIR)/lib/libnetvfs-bridge-ffi-fake.so \
    NETVFS_BACKEND_PATH=$(BUILD_DIR)/lib/netvfs/test-backends \
    NETVFS_RS_LIB=$(BUILD_DIR)/rust-target/rs-test/libnetvfs_rs.so \
    NETVFS_TRANSLATIONS=$(BUILD_DIR)/translations
ifeq ($(SANITIZE),1)
RUST_HOST := $(shell rustc -vV | sed -n 's/^host: //p' | tr a-z- A-Z_)
FFI_TEST_ENV += CARGO_TARGET_$(RUST_HOST)_RUNNER="env \
    LD_PRELOAD=$$($(CXX) -print-file-name=libasan.so):$$($(CXX) -print-file-name=libubsan.so)"
FFI_TEST_ENV += NETVFS_TEST_SANITIZER=address
endif
check-rust-ffi: all
	cd rust && $(TEST_ENV) $(FFI_TEST_ENV) $(RUST_ENV) $(CARGO) nextest run --locked --workspace $(RUST_FEATURES) \
	    --profile $(NEXTEST_PROFILE) $(NEXTEST_ARGS) -E 'package(netvfs-bridge)'
	cd rust && $(TEST_ENV) $(FFI_TEST_ENV) $(RUST_ENV) $(CARGO) test --locked --workspace $(RUST_FEATURES) --test ffi

check-unit: all
	$(TEST_ENV) dbus-run-session -- $(MAKE) -C $(BUILD_DIR)/tests \
	    $(if $(findstring -j,$(MAKEFLAGS)),,-j$(JOBS)) -Otarget check TESTRUNNER="dbus-run-session --"

check-interop: all
	$(TEST_ENV) ./tests/interop/run.sh $(BUILD_DIR)

PACKAGE_ROOT := $(BUILD_DIR)/install-root
PACKAGE_FILES = ./tools/ci/check-files.py --map "$$($(QMAKE) -query QT_INSTALL_LIBS)=/usr/lib64" \
    --allow-missing '/usr/share/themes/*'
check-packaging: all
	rm -rf $(PACKAGE_ROOT)
	$(MAKE) -s -C $(BUILD_DIR) install INSTALL_ROOT=$(PACKAGE_ROOT) >/dev/null
	rm -rf $(PACKAGE_ROOT)/usr/tests
	$(PACKAGE_FILES) $(PACKAGE_ROOT)
	./tools/ci/check-ffi-lib.sh $(BUILD_DIR)/lib/netvfs/libnetvfs-bridge-ffi.so \
	    "$$($(PACKAGE_FILES) --list $(PACKAGE_ROOT) | sed -n 's|^ *\(/.*/libnetvfs-bridge-ffi\.so\)$$|\1|p')" \
	    $(BUILD_DIR)/libexec/netvfs/netvfs-bridge "$$(getconf GNU_LIBC_VERSION | cut -d ' ' -f 2)"
	./tools/ci/check-rs-lib.sh $(BUILD_DIR)/lib/netvfs/libnetvfs-rs.so "$$(getconf GNU_LIBC_VERSION | cut -d ' ' -f 2)" \
	    "$$($(QMAKE) -query QT_INSTALL_LIBS)/netvfs/libnetvfs-rs.so" $(BUILD_DIR)/lib/netvfs/test-backends/libnetvfs-mem.so \
	    $(BUILD_DIR)/lib/netvfs/backends/libnetvfs-sftp.so $(BUILD_DIR)/lib/netvfs/backends/libnetvfs-smb.so \
	    $(BUILD_DIR)/lib/netvfs/backends/libnetvfs-webdav.so $(BUILD_DIR)/lib/netvfs/backends/libnetvfs-ftps.so \
	    $(BUILD_DIR)/lib/libnetvfs.so.1
	./tests/packaging/test_packaging.py

coverage:
	rm -rf $(abspath build-coverage)/rust-coverage
	$(MAKE) COVERAGE=1 check
	./tools/ci/rust-coverage.sh $(abspath build-coverage)
	gcovr --root $(CURDIR) --object-directory $(abspath build-coverage) \
	    --filter '$(CURDIR)/src/' --exclude '.*/moc_.*' \
	    --gcov-ignore-parse-errors=negative_hits.warn_once_per_file --gcov-ignore-errors=no_working_dir_found \
	    --exclude-throw-branches --exclude-unreachable-branches \
	    --sonarqube $(abspath build-coverage)/coverage.xml --print-summary

clean:
	rm -rf build build-asan build-coverage

distclean: clean
