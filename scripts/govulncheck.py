#!/usr/bin/env python3
"""
Checks the Go binaries shipped in the Docker image for known vulnerabilities.

Builds the image from docker/Dockerfile and finds every Go binary in it with `go version`. Fails if:
- the Go binaries in the image don't match GO_BINARIES (one is missing from the list, or a listed one is missing
  from the image), so that a new Go binary can't be shipped without being scanned,
- a listed binary has no module information (govulncheck could then check only the standard library),
- a vulnerable function is linked into a binary, unless the vulnerability is listed in .github/govulncheck-ignore.txt
  (vulnerable modules or packages whose vulnerable functions are not linked in are not reported).

A Go binary records the Go release and the module versions it was built with, so the results match exactly what is
shipped.
"""

import json
import os
import subprocess
import sys
import tarfile
import tempfile
from collections import defaultdict
from pathlib import Path

# The Go binaries shipped in the image: the scanning tools, landrun and the Wappalyzer wrapper, all built in the go-build
# stage of docker/Dockerfile. Update this list when adding or removing a Go tool; the check fails until it matches.
GO_BINARIES = {
    "/usr/local/bin/fingerprintx",
    "/usr/local/bin/gau",
    "/usr/local/bin/katana",
    "/usr/local/bin/landrun",
    "/usr/local/bin/naabu",
    "/usr/local/bin/nuclei",
    "/usr/local/bin/subfinder",
    "/usr/local/bin/wappalyzer",
}

GOVULNCHECK = "golang.org/x/vuln/cmd/govulncheck@v1.10.0"
# A separate tag, so that the certpl/artemis:latest image used by docker compose is left alone.
IMAGE = "artemis-govulncheck"
# Every executable or library in the image (Go binaries included) is an ELF file, which starts with these 4 bytes.
ELF_MAGIC = b"\x7fELF"

REPO_ROOT = Path(__file__).resolve().parent.parent
IGNORE_FILE = REPO_ROOT / ".github" / "govulncheck-ignore.txt"


def read_ignored_vulnerabilities() -> set[str]:
    """Returns the IDs from the ignore file: one per line, with a comment after #."""
    ignored = set()
    for line in IGNORE_FILE.read_text().splitlines():
        vulnerability_id = line.split("#")[0].strip()
        if vulnerability_id:
            ignored.add(vulnerability_id)
    return ignored


def install_govulncheck(directory: Path) -> Path:
    subprocess.run(["go", "install", GOVULNCHECK], env={**os.environ, "GOBIN": str(directory)}, check=True)
    return directory / "govulncheck"


def extract_elf_files(destination: Path) -> None:
    """Builds the image and saves every ELF file in it to destination, under its path in the image."""
    # Optional, used by the GitHub API cache warmup in the Dockerfile. Only the name of the variable is passed here, so
    # that the key isn't visible in the process list.
    secret = ["--secret", "id=github_api_key,env=GITHUB_API_KEY"] if os.environ.get("GITHUB_API_KEY") else []
    # --pull: a cached old base image (local runs, self-hosted runners) would hide standard library vulnerabilities.
    subprocess.run(
        ["docker", "build", "--pull", *secret, "-f", REPO_ROOT / "docker" / "Dockerfile", "-t", IMAGE, REPO_ROOT],
        check=True,
    )
    container = subprocess.run(["docker", "create", IMAGE], check=True, capture_output=True, text=True).stdout.strip()
    try:
        export = subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=export.stdout, mode="r|") as image:
            for member in image:
                if not member.isfile():
                    continue
                file = image.extractfile(member)
                if file is None or file.read(4) != ELF_MAGIC:
                    continue
                target = destination / os.path.normpath(member.name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(ELF_MAGIC + file.read())
        if export.wait() != 0:
            raise subprocess.CalledProcessError(export.returncode, export.args)
    finally:
        subprocess.run(["docker", "rm", container], check=True, stdout=subprocess.DEVNULL)


def find_go_binaries(directory: Path) -> dict[str, str]:
    """Returns the Go binaries in directory (recursively): their paths in the image, with their Go releases."""
    # `go version <directory>` prints a "<path>: <Go release>" line for each Go binary and skips other files.
    output = subprocess.run(["go", "version", directory], check=True, capture_output=True, text=True).stdout
    binaries = {}
    for line in output.splitlines():
        path, go_release = line.rsplit(": ", 1)
        binaries["/" + str(Path(path).relative_to(directory))] = go_release
    return binaries


def has_module_information(binary: Path) -> bool:
    # `go version -m` prints the build information, including a "mod" line for the main module.
    output = subprocess.run(["go", "version", "-m", binary], check=True, capture_output=True, text=True).stdout
    return any(line.startswith("\tmod\t") for line in output.splitlines())


def find_linked_vulnerabilities(govulncheck: Path, binary: Path) -> set[str]:
    """Returns the IDs of the vulnerabilities whose vulnerable functions are linked into the binary."""
    output = subprocess.run(
        [govulncheck, "-mode", "binary", "-scan", "symbol", "-format", "sarif", binary],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    # With -scan symbol, each vulnerability is reported at its most precise level: "error" means that a vulnerable
    # function is linked in, "warning" and "note" that only a vulnerable package or module is.
    return {
        result["ruleId"]
        for run in json.loads(output)["runs"]
        for result in run["results"]
        if result["level"] == "error"
    }


def main() -> int:
    ignored = read_ignored_vulnerabilities()
    errors = []
    found: dict[str, list[str]] = defaultdict(list)  # vulnerability ID -> paths of the binaries in the image

    with tempfile.TemporaryDirectory() as work_directory_name:
        work_directory = Path(work_directory_name)
        govulncheck = install_govulncheck(work_directory)
        image_directory = work_directory / "image"
        extract_elf_files(image_directory)
        go_binaries = find_go_binaries(image_directory)

        for path in sorted(go_binaries.keys() - GO_BINARIES):
            errors.append(f"{path} is a Go binary that isn't in GO_BINARIES. Add it there, so that it gets scanned.")
        for path in sorted(GO_BINARIES - go_binaries.keys()):
            errors.append(f"{path} is in GO_BINARIES, but there is no such Go binary in the image.")
        for path in sorted(GO_BINARIES & go_binaries.keys()):
            binary = image_directory / path.lstrip("/")
            if not has_module_information(binary):
                errors.append(f"{path} has no module information, so govulncheck can't check its dependencies.")
                continue
            print(f"Scanning {path} ({go_binaries[path]})")
            for vulnerability_id in find_linked_vulnerabilities(govulncheck, binary):
                found[vulnerability_id].append(path)

    for error in errors:
        print(f"::error::{error}")
    for vulnerability_id, paths in sorted(found.items()):
        details = f"{vulnerability_id} (https://pkg.go.dev/vuln/{vulnerability_id}) in {', '.join(paths)}"
        if vulnerability_id in ignored:
            print(f"Ignored: {details}")
        else:
            print(f"::error::Not in {IGNORE_FILE.name}: {details}")
            errors.append(details)
    for vulnerability_id in sorted(ignored - found.keys()):
        print(f"::warning::{vulnerability_id} is no longer reported, remove it from {IGNORE_FILE.name}.")

    if errors:
        return 1
    print("All Go binaries in the image were scanned, no unexpected vulnerabilities.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
