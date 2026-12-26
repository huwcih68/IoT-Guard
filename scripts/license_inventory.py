"""List direct dependencies from local package metadata without importing them."""

import argparse
import json
import re
import tomllib
from collections import defaultdict
from importlib.metadata import distributions
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/THIRD_PARTY_LICENSES.md"
START = "<!-- direct-dependencies -->"
END = "<!-- /direct-dependencies -->"


def toml(path):
    with path.open("rb") as stream:
        return tomllib.load(stream)


def npm():
    manifest = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    for section, scope in [("dependencies", "UI"), ("devDependencies", "UI dev")]:
        for name in manifest[section]:
            path = ROOT / "node_modules" / name / "package.json"
            info = json.loads(path.read_text(encoding="utf-8"))
            if info["name"] != name:
                raise ValueError(f"Unexpected installed npm alias for {name}")
            yield "npm", name, info["version"], info["license"], scope


def rust():
    cache = ROOT / ".tools/cargo/registry/src"
    for directory, scope in (
        ("src-tauri", "Desktop"),
        ("sensor", "Sensor"),
        ("crates/shared-core", "Core"),
        ("ml", "Parity"),
    ):
        manifest = toml(ROOT / directory / "Cargo.toml")
        lock = toml(ROOT / directory / "Cargo.lock")["package"]
        owner = next(p for p in lock if p["name"] == manifest["package"]["name"])
        for section, suffix in [
            ("dependencies", ""),
            ("build-dependencies", " build"),
            ("dev-dependencies", " dev"),
        ]:
            for name, spec in manifest.get(section, {}).items():
                if isinstance(spec, dict):
                    if "path" in spec:
                        continue
                    name = spec.get("package", name)
                (ref,) = [s for s in owner["dependencies"] if s.split()[0] == name]
                parts = ref.split()
                (package,) = [
                    p
                    for p in lock
                    if p["name"] == name
                    and (len(parts) == 1 or p["version"] == parts[1])
                ]
                version = package["version"]
                paths = list(cache.glob(f"*/{name}-{version}/Cargo.toml"))
                if not paths:
                    raise FileNotFoundError(
                        f"Missing cached crate metadata for {name} {version}"
                    )
                info = toml(paths[0])["package"]
                yield "Cargo", name, version, info["license"], scope + suffix


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def python():
    manifest = toml(ROOT / "ml/pyproject.toml")
    env = ROOT / "ml/.venv"
    roots = [env / "Lib/site-packages", *env.glob("lib/python*/site-packages")]
    installed = {
        normalize(d.name): d for d in distributions(path=[str(p) for p in roots])
    }
    locked = {
        normalize(d["name"]): d["version"] for d in toml(ROOT / "ml/uv.lock")["package"]
    }
    for requirements, scope in [
        (manifest["project"]["dependencies"], "ML"),
        (manifest["dependency-groups"]["dev"], "ML dev"),
    ]:
        for spec in requirements:
            name = normalize(re.match(r"[a-zA-Z0-9_.-]+", spec).group())
            dist = installed[name]
            if locked[name] != dist.version:
                raise ValueError(
                    f"Local Python version differs from uv.lock for {name}"
                )
            meta = dist.metadata
            license_text = meta.get("License-Expression") or meta["License"]
            yield (
                "PyPI",
                name,
                dist.version,
                license_text.splitlines()[0].strip(),
                scope,
            )


def collect():
    packages = defaultdict(list)
    for source in [npm, rust, python]:
        for registry, name, version, license_text, scope in source():
            if not isinstance(license_text, str) or not license_text:
                raise ValueError(f"Review license metadata for {name}")
            packages[registry, name, version, license_text].append(scope)
    for (registry, name, version, terms), scopes in sorted(packages.items()):
        url = {
            "Cargo": f"https://crates.io/crates/{name}/{version}",
            "npm": f"https://www.npmjs.com/package/{name}/v/{version}",
            "PyPI": f"https://pypi.org/project/{name}/{version}/",
        }[registry]
        yield {
            "registry": registry,
            "package": name,
            "version": version,
            "license": terms,
            "scopes": sorted(scopes),
            "source": url,
        }


def table(records):
    lines = [
        START,
        "",
        f"{len(records)} distinct direct package versions across the four Rust manifests, frontend and ML environment.",
        "",
        "| Registry | Package | Version | Declared license | Used by |",
        "|---|---|---|---|---|",
    ]
    for r in records:
        terms = r["license"].replace("|", "\\|")
        lines.append(
            f"| {r['registry']} | [{r['package']}]({r['source']}) | {r['version']} | {terms} | {', '.join(r['scopes'])} |"
        )
    return "\n".join([*lines, "", END])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--write", action="store_true", help="Refresh the Markdown table only"
    )
    actions.add_argument("--check", action="store_true", help="Fail on inventory drift")
    args = parser.parse_args()
    records = list(collect())
    if not args.write and not args.check:
        print(json.dumps(records, indent=2))
        return
    current = DOC.read_text(encoding="utf-8")
    if current.count(START) != 1 or current.count(END) != 1:
        raise ValueError("Missing or duplicate inventory markers")
    before, _, remaining = current.partition(START)
    _, _, after = remaining.partition(END)
    updated = before + table(records) + after
    if args.write:
        DOC.write_text(updated, encoding="utf-8", newline="\n")
    elif current != updated:
        raise SystemExit("Dependency inventory differs from locally installed metadata")
    print(f"Verified {len(records)} direct package versions")


if __name__ == "__main__":
    main()
