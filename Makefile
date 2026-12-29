# 41Swara Smart Contract Scanner - Makefile
# The version lives in Cargo.toml; this file no longer carries a copy of it (the header
# said 0.4.0 for nine releases).
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1

# Honour CARGO_TARGET_DIR: hard-coding `target/release` installed a stale binary (or
# nothing at all) whenever the caller redirected cargo's output directory.
CARGO_TARGET_DIR ?= target
RELEASE_DIR := $(CARGO_TARGET_DIR)/release
DEBUG_DIR := $(CARGO_TARGET_DIR)/debug

.PHONY: all build release setup install install-bin install-man install-user uninstall clean test lint man help

all: build

# Build debug version
build:
	cargo build

# Build release version (optimized)
release:
	cargo build --locked --release

# Guided user-local installation; optional flags: make setup INSTALL_ARGS=--install-rust
setup:
	bash install.sh $(INSTALL_ARGS)

# Test and lint, the same way CI does
test:
	cargo test --locked

lint:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

# Regenerate the man page option list from --help
man: build
	python3 scripts/gen_man.py --binary "$(DEBUG_DIR)/41swara"

# Install everything (binary + man pages)
install: install-bin install-man
	@echo ""
	@echo "Installation complete (v$(VERSION))!"
	@echo "  Binary: $(BINDIR)/41"
	@echo "  Man page: $(MANDIR)/41.1"
	@echo ""
	@echo "Usage:"
	@echo "  41 --help"
	@echo "  man 41"

# Install binary only
install-bin: release
	@echo "Installing binaries to $(BINDIR)..."
	@mkdir -p "$(BINDIR)"
	@cp "$(RELEASE_DIR)/41" "$(BINDIR)/"
	@cp "$(RELEASE_DIR)/41swara" "$(BINDIR)/"
	@chmod 755 "$(BINDIR)/41"
	@chmod 755 "$(BINDIR)/41swara"
	@echo "Binaries installed."

# Install man pages only
install-man:
	@echo "Installing man pages to $(MANDIR)..."
	@mkdir -p "$(MANDIR)"
	@cp man/41.1 "$(MANDIR)/"
	@cp man/41swara.1 "$(MANDIR)/"
	@chmod 644 "$(MANDIR)/41.1"
	@chmod 644 "$(MANDIR)/41swara.1"
	@if command -v mandb >/dev/null 2>&1; then \
		echo "Updating man database..."; \
		mandb -q 2>/dev/null || true; \
	fi
	@echo "Man pages installed."

# Uninstall everything
uninstall:
	@echo "Removing installed files..."
	@rm -f "$(BINDIR)/41"
	@rm -f "$(BINDIR)/41swara"
	@rm -f "$(MANDIR)/41.1"
	@rm -f "$(MANDIR)/41swara.1"
	@if command -v mandb >/dev/null 2>&1; then \
		mandb -q 2>/dev/null || true; \
	fi
	@echo "Uninstall complete."

# Clean build artifacts
clean:
	cargo clean

# User-local installation (no sudo required)
install-user:
	@$(MAKE) install PREFIX="$(HOME)/.local" MANDIR="$(HOME)/.local/share/man/man1"
	@echo ""
	@echo "Make sure these are in your PATH and MANPATH:"
	@echo "  export PATH=\"\$$HOME/.local/bin:\$$PATH\""
	@echo "  export MANPATH=\"\$$HOME/.local/share/man:\$$MANPATH\""

# Show help
help:
	@echo "41Swara Smart Contract Scanner v$(VERSION) - Build & Install"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  all           Build debug version (default)"
	@echo "  build         Build debug version"
	@echo "  release       Build optimized release version"
	@echo "  setup         Install both commands with prerequisite checks (no sudo)"
	@echo "  test          Run the test suite (cargo test --locked)"
	@echo "  lint          Run cargo fmt --check and clippy with -D warnings"
	@echo "  man           Regenerate man/41.1 option list from --help"
	@echo "  install       Install binary and man pages (requires sudo)"
	@echo "  install-user  Install to ~/.local (no sudo required)"
	@echo "  install-bin   Install binary only"
	@echo "  install-man   Install man pages only"
	@echo "  uninstall     Remove installed files"
	@echo "  clean         Remove build artifacts"
	@echo "  help          Show this help"
	@echo ""
	@echo "Respects CARGO_TARGET_DIR (currently: $(CARGO_TARGET_DIR))."
	@echo ""
	@echo "Examples:"
	@echo "  make release           # Build optimized binary"
	@echo "  sudo make install      # System-wide install"
	@echo "  make install-user      # User-local install (no sudo)"
	@echo ""
	@echo "After installation:"
	@echo "  41 --help              # Show scanner help"
	@echo "  man 41                 # View manual page"
