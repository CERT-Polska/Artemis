#!/usr/bin/env python3
"""
Checks every Go binary shipped in the Docker image for known vulnerabilities.

Builds the image from docker/Dockerfile and goes through all files in it. Every file that is a Go binary is scanned
with govulncheck: a Go binary records the Go release and the module versions it was built with, so the results match
exactly what is shipped.

Fails if:
- a vulnerable function is linked into a binary, unless the vulnerability is listed in .github/govulncheck-ignore.txt
  (vulnerable modules or packages whose vulnerable functions are not linked in are not reported),
- a binary can't be fully checked: a Go binary without readable build or module information, or a packed executable,
  whose contents can't be inspected at all. Such a binary is never skipped silently.
"""

import json
import os
import subprocess
import sys
import tarfile
import tempfile
from collections import defaultdict
from pathlib import Path

GOVULNCHECK = "golang.org/x/vuln/cmd/govulncheck@v1.10.0"
# A separate tag, so that the certpl/artemis:latest image used by docker compose is left alone.
IMAGE = "artemis-govulncheck"

# Every Go binary contains its build information (marked with this string, since Go 1.13) and the Go runtime, even
# when stripped. Checking for both means that a Go binary whose build information was removed is still recognized.
GO_BINARY_MARKERS = [b"\xff Go buildinf:", b"runtime.gopanic"]
# Packed executables (UPX) hide their contents, so whether they are Go binaries can't be told.
PACKED_EXECUTABLE_MARKER = b"UPX!"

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


def extract_executables_to_check(destination: Path) -> tuple[list[str], list[str]]:
    """
    Builds the image and goes through all of its files. Saves the Go binaries to destination, under their paths in
    the image. Returns the paths of the Go binaries and of the packed executables.
    """
    # --pull: a cached old base image (local runs, self-hosted runners) would hide standard library vulnerabilities.
    subprocess.run(
        ["docker", "build", "--pull", "-f", REPO_ROOT / "docker" / "Dockerfile", "-t", IMAGE, REPO_ROOT], check=True
    )
    container = subprocess.run(["docker", "create", IMAGE], check=True, capture_output=True, text=True).stdout.strip()
    go_binaries = []
    packed_executables = []
    try:
        export = subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=export.stdout, mode="r|") as image:
            for member in image:
                if not member.isfile():
                    continue
                file = image.extractfile(member)
                if file is None or file.read(4) != b"\x7fELF":
                    continue
                content = b"\x7fELF" + file.read()
                path = os.path.normpath(member.name)
                if any(marker in content for marker in GO_BINARY_MARKERS):
                    go_binaries.append(path)
                    target = destination / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content)
                elif PACKED_EXECUTABLE_MARKER in content:
                    packed_executables.append(path)
        if export.wait() != 0:
            raise subprocess.CalledProcessError(export.returncode, export.args)
    finally:
        subprocess.run(["docker", "rm", container], check=True, stdout=subprocess.DEVNULL)
    return go_binaries, packed_executables


def read_go_release(binary: Path) -> tuple[str | None, str | None]:
    """
    Returns the Go release the binary was built with, or the reason why govulncheck can't fully check it: without
    build information govulncheck can't read the binary at all, and without module information it can check only
    the standard library.
    """
    # `go version -m` prints "<path>: <Go release>" and then the build information, one item per line.
    result = subprocess.run(["go", "version", "-m", binary], capture_output=True, text=True)
    lines = result.stdout.splitlines()
    if result.returncode != 0 or not lines or not lines[0].startswith(f"{binary}: go"):
        return None, "`go version` can't read its build information"
    if not any(line.startswith("\tmod\t") for line in lines[1:]):
        return None, "it has no module information"
    return lines[0].rsplit(" ", 1)[1], None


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
    not_checked: dict[str, str] = {}  # path in the image -> why it can't be checked

    with tempfile.TemporaryDirectory() as work_directory_name:
        work_directory = Path(work_directory_name)
        govulncheck = install_govulncheck(work_directory)
        image_directory = work_directory / "image"
        go_binaries, packed_executables = extract_executables_to_check(image_directory)

        if not go_binaries:
            print("No Go binaries found in the image", file=sys.stderr)
            return 1
        for path in packed_executables:
            not_checked["/" + path] = "it is packed, so whether it is a Go binary can't be told"
        for path in sorted(go_binaries):
            path_in_image = "/" + path
            go_release, problem = read_go_release(image_directory / path)
            if problem:
                not_checked[path_in_image] = problem
                continue
            print(f"Scanning {path_in_image} ({go_release})")
            for vulnerability_id in find_linked_vulnerabilities(govulncheck, image_directory / path):
                found[vulnerability_id].append(path_in_image)

    failed = False
    for path_in_image, problem in sorted(not_checked.items()):
        print(f"::error::{path_in_image} can't be checked by govulncheck: {problem}.")
        failed = True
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
        print("All Go binaries in the image were checked, no unexpected vulnerabilities.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
