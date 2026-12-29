# Installation

[Back to the README](../README.md)

41Swara is installed from source. The install builds two equivalent commands,
`41` and `41swara`, using Rust 1.87 or later. Internet access is needed to fetch
source, Rust when requested, and uncached dependencies. Default scans run locally
after installation.

## Prerequisites

The build needs a C compiler and platform development tools for native Rust
dependencies. Git is needed to clone a checkout; curl is used by the optional
Rust bootstrap.

### Ubuntu, Debian, or Ubuntu inside WSL

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libssl-dev curl git
```

These are system packages; the scanner itself is installed as your normal user.
For another Linux distribution, install its equivalent C build tools, Git, and curl.

### macOS

Install Apple's command-line development tools and finish their setup before
running the installer:

```bash
xcode-select --install
```

### Native Windows

Use the [official Rust installer](https://rust-lang.org/tools/install/) and install
the [MSVC C++ build tools](https://rust-lang.github.io/rustup/installation/windows-msvc.html)
when prompted. Reopen PowerShell afterward, then run:

```powershell
cargo install --locked --git https://github.com/smoke-hux/41Swara-tool.git solidity_scanner
41 --version
```

The default command directory is `%USERPROFILE%\.cargo\bin`. The Bash installer
is for Linux/macOS/WSL; native Windows uses Cargo directly. Installer tests run on
Linux and macOS in CI; a native Windows build is not currently part of that matrix.

## Install from GitHub with Cargo

If Rust and the build tools are already installed:

```bash
cargo install --locked --git https://github.com/smoke-hux/41Swara-tool.git solidity_scanner
41 --version
41swara --version
```

This installs the source currently on GitHub's default branch. To install a
reviewed revision, add `--rev COMMIT_SHA`. To install changes that exist only in
your checkout, use the local installer below.

Cargo manages both binaries and the installation record. See the
[Cargo installation reference](https://doc.rust-lang.org/cargo/commands/cargo-install.html)
for source selection and custom roots.

## Install from a checkout

```bash
git clone --depth 1 https://github.com/smoke-hux/41Swara-tool.git
cd 41Swara-tool
bash install.sh --install-rust
```

`--install-rust` allows the installer to download official rustup when missing,
then install a stable Rust toolchain if the current toolchain is missing, broken,
or older than the minimum in `Cargo.toml`. An existing supported toolchain is
reused. When a toolchain is set up, the build uses `rustup run stable cargo`;
the script does not change an existing default toolchain or edit shell profiles.
See [Rust's installation instructions](https://rust-lang.org/tools/install/) if
you prefer to set up Rust yourself.

With working Rust, run `bash install.sh` (or `make setup`). The installer checks
the C compiler, builds this checkout using `cargo install --locked --bins`, and
runs `--version` on both installed commands. Cargo's normal overwrite checks
remain in effect; the installer does not force-replace another package's commands.

The first optimized build can take several minutes and needs disk space for
dependencies and build output. Progress and build failures come directly from Cargo.

## Installer options

```bash
bash install.sh --help
bash install.sh --root "$HOME/.local"
bash install.sh --offline
```

| Option | Behavior |
| --- | --- |
| `--install-rust` | Allow Rust setup/update if needed; curl is needed when rustup is absent. |
| `--root DIR` | Install to `DIR/bin`; relative paths are relative to your current directory. |
| `--offline` | Use cached dependencies only. Rust must already work; this mode never bootstraps it. |
| `--help` | Show options without building or installing anything. |

The installer's default root is `CARGO_INSTALL_ROOT`, then `CARGO_HOME`, then
`~/.cargo`. It passes that root explicitly to Cargo. Direct `cargo install` also
supports Cargo's `install.root` configuration, which this wrapper does not read.
`CARGO_TARGET_DIR` can be used to relocate build output; it does not change the
installation directory.

For offline installation, use a local checkout with `Cargo.lock`, an installed
Rust toolchain, and dependencies already available in Cargo's cache. `--offline`
does not download missing dependencies or install system build tools.

## Make the commands available in your terminal

Rust's installer normally configures PATH. If `41` is not found, reopen the
terminal. For the default root in Bash or Zsh, you can also run:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
41 --version
```

For `--root "$HOME/.local"`, use `$HOME/.local/bin` instead. Use the actual root
if `CARGO_HOME` or `CARGO_INSTALL_ROOT` is customized. Add the appropriate export
to your shell's startup file if you want it to persist. The local installer
prints the path but leaves startup files under your control.

In PowerShell, the equivalent for the default root is:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
41 --version
```

## Update and uninstall

Repeat the GitHub Cargo command to install the current remote version. For a
checkout, update it and rerun the installer:

```bash
git pull --ff-only
bash install.sh
```

If the new version needs a newer compiler, rerun with `--install-rust`. Pass the
same `--root` used for the original install. Reinstalling also refreshes the
embedded incident snapshot.

Uninstall a default Cargo installation:

```bash
cargo uninstall solidity_scanner
```

For a custom root:

```bash
cargo uninstall --root "$HOME/.local" solidity_scanner
```

This removes the scanner commands, not your contracts, reports, or Rust toolchain.
Legacy `make install` / `make install-user` installations use a separate layout;
remove those with `make uninstall` and the same `PREFIX`, `BINDIR`, and `MANDIR`
used to install them.

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| `cargo` or `rustc` not found | Reopen the terminal after Rust setup, or use `bash install.sh --install-rust`. |
| Rust is too old | Use `--install-rust`, or install a sufficiently recent toolchain and select it for the build. |
| C compiler/linker missing | Install the platform build tools above. On macOS, finish the Xcode tools setup first. |
| Permission denied writing binaries | Use a user-owned `--root`, such as `$HOME/.local`, instead of running Cargo with sudo. |
| `41` not found after a successful build | Add the chosen root's `bin` directory to PATH. |
| `41` reports an older version | Run `command -v 41` (PowerShell: `Get-Command 41`) and check for an earlier installation ahead of the new one in PATH. |
| Cargo reports an existing conflicting binary | Inspect the command's owner/location and remove or relocate that conflicting installation before retrying. |
| Download or offline-cache failure | Check connectivity, or populate Cargo's dependency cache before using `--offline`. |
| Compiler is killed or runs out of resources | Retry with `CARGO_BUILD_JOBS=1 bash install.sh` and check available memory/disk space. |
| Scan exits `1`, `2`, or `3` | These are finding statuses; read the report. They do not mean installation failed. See [exit codes](../README.md#exit-codes). |

For a bug report, include your OS, the install command, and `41 --version-full`
(or Rust/Cargo versions if installation failed), plus the relevant error text.
