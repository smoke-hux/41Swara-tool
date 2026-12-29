#!/usr/bin/env bash
# Install this checkout without sudo. Cargo owns the installed binaries so that
# upgrades and `cargo uninstall` use the same installation metadata.
set -euo pipefail

usage() {
    cat <<'EOF'
Install 41Swara from this checkout (Linux, macOS, or WSL).

Usage: bash install.sh [options]

  --install-rust  Install/update Rust through rustup if Rust is missing or too old
  --root DIR      Install to DIR/bin (default: CARGO_INSTALL_ROOT, CARGO_HOME,
                  or ~/.cargo, in that order)
  --offline       Use only cached Cargo dependencies; never bootstrap Rust
  -h, --help      Show this help

Both 41 and 41swara are installed. A C compiler is required. The installer does
not use sudo or edit shell startup files. Re-run it to install an updated checkout.
EOF
}

fail() {
    printf '41Swara installer: %s\n' "$*" >&2
    exit 1
}

bootstrap_rust=false
offline=false
install_root=''
while (($#)); do
    case "$1" in
        --install-rust) bootstrap_rust=true; shift ;;
        --offline) offline=true; shift ;;
        --root)
            [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || fail '--root requires a directory.'
            install_root=$2
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown option: $1. Run bash install.sh --help." ;;
    esac
done

project_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ -f "$project_dir/Cargo.toml" && -f "$project_dir/Cargo.lock" ]] ||
    fail 'Keep install.sh beside Cargo.toml and Cargo.lock in the cloned repository.'
minimum_rust=$(sed -n 's/^rust-version = "\([^"]*\)".*/\1/p' "$project_dir/Cargo.toml")
[[ "$minimum_rust" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] ||
    fail 'Cannot read the minimum Rust version from Cargo.toml.'

case "$(uname -s)" in
    Linux) compiler_help='On Ubuntu/Debian: sudo apt-get install build-essential. See docs/INSTALLATION.md for other systems.' ;;
    Darwin) compiler_help='Install Apple command-line tools with: xcode-select --install' ;;
    *) fail 'Use cargo install on native Windows, or run this installer inside WSL. See docs/INSTALLATION.md.' ;;
esac
command -v "${CC:-cc}" >/dev/null 2>&1 || fail "A C compiler is required. $compiler_help"

# Recover a rustup installation that is present but absent from the caller's PATH.
cargo_home=${CARGO_HOME:-${HOME:?HOME must be set}/.cargo}
caller_path=$PATH
install_root=${install_root:-${CARGO_INSTALL_ROOT:-$cargo_home}}
case "$install_root" in
    /*) ;;
    *) install_root="$PWD/$install_root" ;;
esac
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
    export PATH="$cargo_home/bin:$PATH"
fi

cargo_command=(cargo)
rustc_command=(rustc)
rust_is_supported() {
    local output major minor patch required_major required_minor required_patch
    command -v "${cargo_command[0]}" >/dev/null 2>&1 || return 1
    output=$("${rustc_command[@]}" --version 2>/dev/null) || return 1
    [[ "$output" =~ ^rustc\ ([0-9]+)\.([0-9]+)\.([0-9]+) ]] || return 1
    major=${BASH_REMATCH[1]}
    minor=${BASH_REMATCH[2]}
    patch=${BASH_REMATCH[3]}
    IFS=. read -r required_major required_minor required_patch <<< "$minimum_rust"
    required_patch=${required_patch:-0}
    ((major > required_major ||
      (major == required_major && minor > required_minor) ||
      (major == required_major && minor == required_minor && patch >= required_patch))) || return 1
    "${cargo_command[@]}" --version >/dev/null 2>&1
}

temporary_dir=''
cleanup() {
    if [[ -n "$temporary_dir" ]]; then
        rm -rf -- "$temporary_dir"
    fi
}
trap cleanup EXIT

if ! rust_is_supported; then
    if $offline; then
        fail "Rust $minimum_rust+ and Cargo must already be installed for --offline. See docs/INSTALLATION.md."
    fi
    $bootstrap_rust || fail "Rust $minimum_rust+ and Cargo are required. Re-run with --install-rust, or install Rust from https://rustup.rs."
    if ! command -v rustup >/dev/null 2>&1; then
        # An existing rustup may have been hidden even when another Cargo was on PATH.
        export PATH="$cargo_home/bin:$PATH"
    fi
    if ! command -v rustup >/dev/null 2>&1; then
        command -v curl >/dev/null 2>&1 || fail 'Install curl to use --install-rust, or install Rust from https://rustup.rs.'
        temporary_dir=$(mktemp -d "${TMPDIR:-/tmp}/41swara-rustup.XXXXXX")
        printf 'Downloading the official Rust installer...\n'
        curl --proto '=https' --tlsv1.2 --fail --show-error --silent --location \
            https://sh.rustup.rs -o "$temporary_dir/rustup-init.sh" || fail 'Rust installer download failed. No scanner was installed.'
        sh "$temporary_dir/rustup-init.sh" -y --profile minimal --no-modify-path \
            --default-toolchain stable || fail 'Rust setup failed. See docs/INSTALLATION.md.'
        export PATH="$cargo_home/bin:$PATH"
    else
        printf 'Installing the stable Rust toolchain...\n'
        rustup toolchain install stable --profile minimal || fail 'Could not install the stable Rust toolchain.'
    fi
    # A distro Cargo may precede rustup's shims on PATH. Select the managed
    # toolchain explicitly instead of relying on Cargo's +toolchain shorthand.
    cargo_command=(rustup run stable cargo)
    rustc_command=(rustup run stable rustc)
    rust_is_supported || fail "Rust setup did not provide a working Rust $minimum_rust+ toolchain."
fi

printf 'Installing 41Swara from %s\nDestination: %s/bin\nThe first optimized build can take several minutes.\n' "$project_dir" "$install_root"
install_args=(install --locked --path "$project_dir" --bins --root "$install_root")
if $offline; then
    install_args+=(--offline)
fi
"${cargo_command[@]}" "${install_args[@]}" ||
    fail 'Build/install failed. Review the Cargo error above and docs/INSTALLATION.md.'

for binary in 41 41swara; do
    "$install_root/bin/$binary" --version || fail "Installed $binary did not start successfully."
done
printf '\nInstalled both commands successfully.\n'
case ":$caller_path:" in
    *":$install_root/bin:"*) ;;
    *) printf 'Add the install directory to your shell PATH:\n  export PATH=%q:"$PATH"\n' "$install_root/bin" ;;
esac
# Even when PATH was repaired in this process, the parent shell still needs it.
printf 'If your terminal cannot find 41, reopen it or add %s/bin to PATH.\n' "$install_root"
printf '\nFirst scan:\n  41 path/to/contracts/\n\nUninstall:\n  cargo uninstall --root %q solidity_scanner\n' "$install_root"
