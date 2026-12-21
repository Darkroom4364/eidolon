"""Build the native Lab bundle on a supported host; no release or signing step."""

import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {
    ("Darwin", "arm64"): ("macos-arm64", "aarch64-apple-darwin"),
    ("Linux", "x86_64"): ("linux-x86_64", "x86_64-unknown-linux-gnu"),
}
BINARIES = {
    "eidolon-proxy", "eidolon-demo-target", "eidolon-controlled-reality",
    "eidolon-edge-export", "eidolon-semantic-canary-qualify", "degradation-qualify",
}


def build(bundle, target):
    result = subprocess.run(
        ["cargo", "build", "--locked", "--release", "--workspace", "--bins",
         "--target", target, "--message-format=json-render-diagnostics"],
        cwd=ROOT, check=True, stdout=subprocess.PIPE,
    )
    binaries = bundle / "bin"
    binaries.mkdir(parents=True)
    dependencies = set()
    for line in result.stdout.splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact":
            continue
        name = item["target"]["name"]
        if item.get("executable") and name in BINARIES:
            shutil.copy2(item["executable"], binaries / name)
        source = Path(item["manifest_path"]).parent
        if not source.is_relative_to(ROOT) or source == ROOT / "vendor/hyper":
            dependencies.add(source)

    missing = BINARIES - {file.name for file in binaries.iterdir()}
    if missing:
        raise SystemExit(f"Missing executable(s): {sorted(missing)}")
    for source in dependencies:
        dest = bundle / "licenses" / source.name
        for path in source.iterdir():
            if path.name.upper().startswith(("LICENSE", "NOTICE", "COPYING", "EIDOLON_PROVENANCE")):
                dest.mkdir(parents=True, exist_ok=True)
                if path.is_file():
                    shutil.copyfile(path, dest / path.name)
                elif path.is_dir():
                    shutil.copytree(path, dest / path.name)
    for file in ("LICENSE", "README.md", "examples/lab.py"):
        shutil.copyfile(ROOT / file, bundle / Path(file).name)


def main():
    host = (platform.system(), platform.machine())
    if host not in PLATFORMS:
        raise SystemExit("Build on Linux x86_64 or macOS arm64")
    platform_name, target = PLATFORMS[host]
    output = ROOT / "target" / "lab-dist"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        bundle = Path(temp) / f"eidolon-lab-{platform_name}"
        build(bundle, target)
        archive = output / f"{bundle.name}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(bundle, arcname=bundle.name)
        digest = hashlib.sha256()
        with archive.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        archive.with_suffix(".gz.sha256").write_text(f"{digest.hexdigest()}  {archive.name}\n")
        print(archive)


if __name__ == "__main__":
    main()
