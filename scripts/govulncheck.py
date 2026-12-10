#!/usr/bin/env python3
"""
Checks the Go binaries shipped in the Docker image for known vulnerabilities.

Builds the image from docker/Dockerfile, copies out the directories that contain Go binaries and scans each
binary with govulncheck. A Go binary records the Go release and the module versions it was built with, so
the results match exactly what is shipped.

Fails if a vulnerable function is linked into a binary, unless the vulnerability is listed in
.github/govulncheck-ignore.txt. Vulnerable modules or packages whose vulnerable functions are not linked in
are not reported.
"""

import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

GOVULNCHECK = "golang.org/x/vuln/cmd/govulncheck@v1.10.0"
# A separate tag, so that the certpl/artemis:latest image used by docker compose is left alone.
IMAGE = "artemis-govulncheck"
# The directories of the image that contain Go binaries: the scanning tools, landrun and the Wappalyzer wrapper
# (/usr/local/bin) and the Go toolchain. Not the whole /usr/local/go, as its src/ directory contains test data.
GO_BINARY_DIRECTORIES = ["/usr/local/bin", "/usr/local/go/bin", "/usr/local/go/pkg/tool"]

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


def copy_go_binaries_from_image(destination: Path) -> None:
    """Builds the image and copies GO_BINARY_DIRECTORIES into destination, keeping their paths."""
    subprocess.run(["docker", "build", "-f", REPO_ROOT / "docker" / "Dockerfile", "-t", IMAGE, REPO_ROOT], check=True)
    container = subprocess.run(["docker", "create", IMAGE], check=True, capture_output=True, text=True).stdout.strip()
    try:
        for directory in GO_BINARY_DIRECTORIES:
            target = destination / directory.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["docker", "cp", f"{container}:{directory}", target], check=True)
    finally:
        subprocess.run(["docker", "rm", container], check=True, stdout=subprocess.DEVNULL)


def find_go_binaries(directory: Path) -> dict[Path, str]:
    """Returns the Go binaries in the directory (recursively) with the Go releases they were built with."""
    # `go version <directory>` prints a "<path>: <Go release>" line for each Go binary and skips other files.
    output = subprocess.run(["go", "version", directory], check=True, capture_output=True, text=True).stdout
    binaries = {}
    for line in output.splitlines():
        path, go_release = line.rsplit(": ", 1)
        binaries[Path(path)] = go_release
    return binaries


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
    found: dict[str, list[str]] = defaultdict(list)  # vulnerability ID -> paths of the binaries in the image

    with tempfile.TemporaryDirectory() as work_directory_name:
        work_directory = Path(work_directory_name)
        govulncheck = install_govulncheck(work_directory)
        image_directory = work_directory / "image"
        copy_go_binaries_from_image(image_directory)

        binaries = find_go_binaries(image_directory)
        if not binaries:
            print("No Go binaries found in the image", file=sys.stderr)
            return 1
        for binary, go_release in sorted(binaries.items()):
            path_in_image = "/" + str(binary.relative_to(image_directory))
            print(f"Scanning {path_in_image} ({go_release})")
            for vulnerability_id in find_linked_vulnerabilities(govulncheck, binary):
                found[vulnerability_id].append(path_in_image)

    failed = False
    for vulnerability_id, paths in sorted(found.items()):
        details = f"{vulnerability_id} (https://pkg.go.dev/vuln/{vulnerability_id}) in {', '.join(paths)}"
        if vulnerability_id in ignored:
            print(f"Ignored: {details}")
        else:
            print(f"::error::Not in {IGNORE_FILE.name}: {details}")
            failed = True
    for vulnerability_id in sorted(ignored - found.keys()):
        print(f"::warning::{vulnerability_id} is no longer reported, remove it from {IGNORE_FILE.name}.")

    if not failed:
        print("No unexpected vulnerabilities.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
