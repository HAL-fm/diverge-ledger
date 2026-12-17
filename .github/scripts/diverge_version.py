"""Prints the version of Diverge an image is built for: the version of
the Diverge SDK its crate's `Cargo.toml` depends on.

usage: python3 .github/scripts/diverge_version.py <crate folder>

Run from the repository's root. Prints exactly one line, `MAJOR.MINOR.PATCH`,
or fails with a message that says why.

How the dependency is found:

1. **In the crate's `[dependencies]`**, under the key `diverge-sdk`, or
   under any key whose `package` is `diverge-sdk`, for a dependency
   renamed. Exactly one is accepted.
2. **`workspace = true`** is followed to the root `Cargo.toml`'s
   `[workspace.dependencies]`, under the same key.
3. **The entry is a string or a table.** A string is the version
   requirement; a table gives it as `version`. A table with no version,
   as a `git` or `path` dependency alone is, is refused.
4. **The requirement names one version.** `1.0.2`, `=1.0.2` and
   `^1.0.2` each name 1.0.2. A requirement that is a range, or names
   less than all three numbers, as `1.0`, `>=1.0.0` or `~1` do, is
   refused: the version an image is built for is one release.
"""
import re
import sys
import tomllib
from pathlib import Path

SDK = "diverge-sdk"
VERSION = re.compile(r"^[=^]?\s*(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def fail(why):
    print(f"::error::{why}", file=sys.stderr)
    raise SystemExit(1)


def load(path):
    try:
        with open(path, "rb") as file:
            return tomllib.load(file)
    except FileNotFoundError:
        fail(f"{path} does not exist")
    except tomllib.TOMLDecodeError as error:
        fail(f"{path} is not valid TOML: {error}")


def entry(dependencies, where):
    """The key and the entry of the SDK among `dependencies`: rule 1."""
    found = [(key, value) for key, value in dependencies.items() if key == SDK or (isinstance(value, dict) and value.get("package") == SDK)]
    if not found:
        fail(f"{where} has no dependency on {SDK}")
    if len(found) > 1:
        fail(f"{where} depends on {SDK} more than once: {', '.join(key for key, _ in found)}")
    return found[0]


def main():
    if len(sys.argv) != 2:
        fail("usage: diverge_version.py <crate folder>")
    crate = Path(sys.argv[1]) / "Cargo.toml"
    key, value = entry(load(crate).get("dependencies", {}), f"{crate} [dependencies]")
    where = f"{crate} [dependencies] {key}"
    # Rule 2.
    if isinstance(value, dict) and value.get("workspace") is True:
        root = Path("Cargo.toml")
        inherited = load(root).get("workspace", {}).get("dependencies", {})
        if key not in inherited:
            fail(f"{where} is inherited from the workspace, and {root} [workspace.dependencies] has no {key}")
        value, where = inherited[key], f"{root} [workspace.dependencies] {key}"
    # Rule 3.
    if isinstance(value, str):
        requirement = value
    elif isinstance(value, dict) and isinstance(value.get("version"), str):
        requirement = value["version"]
    else:
        fail(f"{where} states no version: {value!r}")
    # Rule 4.
    match = VERSION.match(requirement.strip())
    if not match:
        fail(f"{where} requires {requirement!r}, which names no one version, as 1.0.2 does")
    print(".".join(match.groups()))


main()
