"""Exercise installer behavior with isolated tools; no downloads or real installs."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
MOCK_TOOL = r'''
import json
import os
from pathlib import Path
import sys

config_path = Path(os.environ["INSTALL_TEST_CONFIG"])
config = json.loads(config_path.read_text())
name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["INSTALL_TEST_LOG"], "a") as log:
    log.write(json.dumps([name, *args]) + "\n")

if name == "rustup" and args[:2] == ["run", "stable"]:
    name = args[2]
    args = args[3:]

def install_shims(names):
    directory = Path(os.environ["CARGO_HOME"]) / "bin"
    directory.mkdir(parents=True, exist_ok=True)
    for tool in names:
        path = directory / tool
        path.write_text(Path(os.environ["INSTALL_TEST_MOCK"]).read_text())
        path.chmod(0o755)

if name == "rustc":
    print("rustc " + config.get("rust_version", "1.87.0") + " (test build)")
    sys.exit(config.get("rust_exit", 0))
elif name == "cargo":
    if args == ["--version"]:
        print("cargo 1.87.0 (test build)")
        sys.exit(0)
    assert args[0] == "install", args
    if config.get("cargo_exit"):
        sys.exit(config["cargo_exit"])
    bindir = Path(args[args.index("--root") + 1]) / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    for binary in ("41", "41swara"):
        path = bindir / binary
        path.write_text(Path(os.environ["INSTALL_TEST_MOCK"]).read_text())
        path.chmod(0o755)
elif name in ("41", "41swara"):
    assert args == ["--version"], args
    print("41Swara v0.14.0")
    sys.exit(config.get("binary_exit", 0))
elif name == "rustup":
    assert args == ["toolchain", "install", "stable", "--profile", "minimal"], args
    config["rust_version"] = "1.90.0"
    config["rust_exit"] = 0
    config_path.write_text(json.dumps(config))
    install_shims(("rustc", "cargo"))
elif name == "curl":
    if config.get("curl_exit"):
        sys.exit(config["curl_exit"])
    assert "https://sh.rustup.rs" in args, args
    assert args[args.index("--proto") + 1] == "=https", args
    path = Path(args[args.index("-o") + 1])
    path.write_text('#!/bin/sh\nexec "$INSTALL_TEST_PYTHON" "$INSTALL_TEST_BOOTSTRAP" "$@"\n')
elif name == "bootstrap.py":
    assert "--no-modify-path" in args, args
    assert args[args.index("--default-toolchain") + 1] == "stable", args
    config["rust_version"] = "1.90.0"
    config["rust_exit"] = 0
    config_path.write_text(json.dumps(config))
    install_shims(("rustup", "cargo", "rustc"))
elif name == "uname":
    print(config.get("system", "Linux"))
else:
    assert name == "cc", name
'''


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="41swara-installer-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.checkout = self.root / "source checkout"
        self.checkout.mkdir()
        for name in ("install.sh", "Cargo.toml", "Cargo.lock"):
            shutil.copyfile(PROJECT / name, self.checkout / name)
        self.tools = self.root / "tools"
        self.tools.mkdir()
        # Restrict PATH so absent tools cannot fall through to the developer's tools.
        for name in ("cat", "dirname", "sed", "mktemp", "rm", "sh"):
            (self.tools / name).symlink_to(shutil.which(name))
        self.mock = self.root / "mock.py"
        self.mock.write_text(f"#!{sys.executable}\n" + MOCK_TOOL)
        self.mock.chmod(0o755)
        self.bootstrap = self.root / "bootstrap.py"
        shutil.copyfile(self.mock, self.bootstrap)
        self.config = self.root / "config.json"
        self.config.write_text("{}")
        self.log = self.root / "calls.jsonl"
        self.destination = self.root / "installed tools"
        self.env = os.environ.copy()
        for key in ("CC", "BASH_ENV", "ENV", "RUSTC", "RUSTUP_TOOLCHAIN"):
            self.env.pop(key, None)
        self.env.update(
            PATH=str(self.tools),
            CARGO_HOME=str(self.root / "cargo home"),
            CARGO_INSTALL_ROOT=str(self.destination),
            RUSTUP_HOME=str(self.root / "rustup home"),
            TMPDIR=str(self.root),
            INSTALL_TEST_CONFIG=str(self.config),
            INSTALL_TEST_LOG=str(self.log),
            INSTALL_TEST_MOCK=str(self.mock),
            INSTALL_TEST_BOOTSTRAP=str(self.bootstrap),
            INSTALL_TEST_PYTHON=sys.executable,
        )
        for tool in ("cc", "uname", "rustc", "cargo"):
            self.add_tool(tool)

    def add_tool(self, name, directory=None):
        directory = directory or self.tools
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        shutil.copyfile(self.mock, path)
        path.chmod(0o755)

    def configure(self, **values):
        self.config.write_text(json.dumps(values))

    def run_installer(self, *args):
        return subprocess.run(
            ["/bin/bash", str(self.checkout / "install.sh"), *args],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
            timeout=15,
        )

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def installs(self):
        return [call for call in self.calls() if "cargo" in call and "install" in call]

    def test_help_requires_no_compiler_or_rust(self):
        for name in ("cc", "rustc", "cargo"):
            (self.tools / name).unlink()
        result = self.run_installer("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--install-rust", result.stdout)
        self.assertEqual(self.calls(), [])

    def test_invalid_arguments_stop_before_installing(self):
        for args in (("--unknown",), ("--root",), ("--root", "--offline")):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_installer(*args).returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_missing_source_stops_before_downloading(self):
        (self.checkout / "Cargo.lock").unlink()
        result = self.run_installer("--install-rust")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cargo.lock", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_missing_compiler_has_actionable_error(self):
        (self.tools / "cc").unlink()
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("build-essential", result.stderr)
        self.assertEqual(self.installs(), [])

    def test_install_from_other_directory_with_spaces(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installs(), [["cargo", "install", "--locked", "--path", str(self.checkout), "--bins", "--root", str(self.destination)]])
        for name in ("41", "41swara"):
            self.assertIn([name, "--version"], self.calls())
        self.assertIn("Installed both commands successfully", result.stdout)
        self.assertIn("export PATH=", result.stdout)

    def test_explicit_relative_root_overrides_environment(self):
        result = self.run_installer("--root", "custom destination")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installs()[0][-1], str(self.root / "custom destination"))
        self.assertFalse(self.destination.exists())

    def test_default_root_uses_cargo_home(self):
        self.env.pop("CARGO_INSTALL_ROOT")
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installs()[0][-1], self.env["CARGO_HOME"])

    def test_recovers_cargo_home_tools_missing_from_path(self):
        self.env.pop("CARGO_INSTALL_ROOT")
        for name in ("cargo", "rustc"):
            (self.tools / name).unlink()
            self.add_tool(name, Path(self.env["CARGO_HOME"]) / "bin")
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("export PATH=", result.stdout)

    def test_old_rust_does_not_change_toolchain_without_opt_in(self):
        self.configure(rust_version="1.86.0")
        self.add_tool("rustup")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--install-rust", result.stderr)
        self.assertFalse(any(call[0] == "rustup" for call in self.calls()))
        self.assertEqual(self.installs(), [])

    def test_offline_install_passes_flag_and_never_bootstraps(self):
        result = self.run_installer("--offline", "--install-rust")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installs()[0][-1], "--offline")
        self.assertFalse(any(call[0] in ("rustup", "curl") for call in self.calls()))

    def test_offline_missing_rust_cannot_bootstrap(self):
        (self.tools / "rustc").unlink()
        self.add_tool("curl")
        self.add_tool("rustup")
        result = self.run_installer("--offline", "--install-rust")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--offline", result.stderr)
        self.assertFalse(any(call[0] in ("rustup", "curl") for call in self.calls()))

    def test_existing_rustup_updates_stable_without_changing_default(self):
        self.configure(rust_version="1.86.0")
        self.add_tool("rustup")
        result = self.run_installer("--install-rust")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(["rustup", "toolchain", "install", "stable", "--profile", "minimal"], self.calls())
        self.assertEqual(self.installs()[0][:4], ["rustup", "run", "stable", "cargo"])

    def test_bootstrap_installs_tools_without_changing_shell_profile(self):
        for name in ("cargo", "rustc"):
            (self.tools / name).unlink()
        self.add_tool("curl")
        result = self.run_installer("--install-rust")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any(call[0] == "bootstrap.py" for call in self.calls()))
        self.assertEqual(self.installs()[0][:4], ["rustup", "run", "stable", "cargo"])
        self.assertEqual(list(self.root.glob("41swara-rustup.*")), [])

    def test_failed_download_never_executes_installer(self):
        (self.tools / "rustc").unlink()
        self.add_tool("curl")
        self.configure(curl_exit=22)
        result = self.run_installer("--install-rust")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("download failed", result.stderr)
        self.assertFalse(any(call[0] == "bootstrap.py" for call in self.calls()))
        self.assertEqual(self.installs(), [])
        self.assertEqual(list(self.root.glob("41swara-rustup.*")), [])

    def test_failed_build_does_not_report_success(self):
        self.configure(cargo_exit=101)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Build/install failed", result.stderr)
        self.assertNotIn("Installed both commands successfully", result.stdout)
        self.assertFalse(any(call[0] in ("41", "41swara") for call in self.calls()))

    def test_unusable_installed_binary_is_a_failure(self):
        self.configure(binary_exit=1)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not start", result.stderr)
        self.assertNotIn("Installed both commands successfully", result.stdout)

    def test_native_windows_gets_cargo_instructions(self):
        self.configure(system="MINGW64_NT-10.0")
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("native Windows", result.stderr)
        self.assertEqual(self.installs(), [])

    def test_macos_uses_same_install_path(self):
        self.configure(system="Darwin")
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
