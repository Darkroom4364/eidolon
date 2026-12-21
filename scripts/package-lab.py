"""Package Lab binaries and their dependency notices for archives or images."""

import argparse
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


def build(bundle, expected, *selection):
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"], cwd=ROOT,
    )
    members = set(json.loads(metadata)["workspace_members"])
    result = subprocess.run(
        ["cargo", "build", "--locked", "--release", *selection,
         "--message-format=json-render-diagnostics"],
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
        if item.get("executable") and name in expected:
            shutil.copy2(item["executable"], binaries / name)
        if item["package_id"] not in members:
            dependencies.add(Path(item["manifest_path"]).parent)

    missing = expected - {file.name for file in binaries.iterdir()}
    if missing:
        raise SystemExit(f"Missing executable(s): {sorted(missing)}")
    licenses = bundle / "licenses"
    licenses.mkdir()
    shutil.copyfile(ROOT / "LICENSE", licenses / "LICENSE")
    for source in dependencies:
        dest = licenses / source.name
        for path in source.iterdir():
            if path.name.upper().startswith(("LICENSE", "NOTICE", "COPYING", "EIDOLON_PROVENANCE")):
                dest.mkdir(parents=True, exist_ok=True)
                if path.is_file():
                    shutil.copyfile(path, dest / path.name)
                elif path.is_dir():
                    shutil.copytree(path, dest / path.name)
        if not dest.is_dir() or not any(
            path.name.upper().startswith(("LICENSE", "COPYING")) for path in dest.iterdir()
        ):
            raise SystemExit(f"Missing dependency license: {source.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container-bin", choices=sorted(BINARIES))
    args = parser.parse_args()
    if args.container_bin:
        build(ROOT / "target/lab-image", {args.container_bin}, "--bin", args.container_bin)
        return

    host = (platform.system(), platform.machine())
    if host not in PLATFORMS:
        raise SystemExit("Build on Linux x86_64 or macOS arm64")
    platform_name, target = PLATFORMS[host]
    output = ROOT / "target" / "lab-dist"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        bundle = Path(temp) / f"eidolon-lab-{platform_name}"
        build(bundle, BINARIES, "--workspace", "--bins", "--target", target)
        (bundle / "licenses/LICENSE").rename(bundle / "LICENSE")
        for file in ("README.md", "examples/lab.py"):
            shutil.copyfile(ROOT / file, bundle / Path(file).name)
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
