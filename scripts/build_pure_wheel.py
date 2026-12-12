"""Pure-Python stdlib PEP 427 wheel builder (zero external build dependencies)."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import tomllib
import zipfile
from pathlib import Path

FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _norm_dist_name(name: str) -> str:
    return name.replace("-", "_")


def _b64_sha256(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_pure_wheel(project_dir: Path, wheel_dir: Path) -> Path:
    pyproject_path = project_dir / "pyproject.toml"
    meta = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    proj = meta["project"]
    name: str = proj["name"]
    version: str = proj["version"]
    dist_name = _norm_dist_name(name)
    src_where = (
        meta.get("tool", {})
        .get("setuptools", {})
        .get("packages", {})
        .get("find", {})
        .get("where", ["src"])
    )
    src_root = project_dir / src_where[0]
    wheel_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = wheel_dir / f"{dist_name}-{version}-py3-none-any.whl"
    dist_info = f"{dist_name}-{version}.dist-info"

    records: list[tuple[str, str, str]] = []

    def _write_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        info = zipfile.ZipInfo(arcname, date_time=FIXED_ZIP_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        zf.writestr(info, data)
        records.append((arcname, _b64_sha256(data), str(len(data))))

    with zipfile.ZipFile(wheel_path, "w") as zf:
        for file_path in sorted(src_root.rglob("*")):
            if not file_path.is_file():
                continue
            if "__pycache__" in file_path.parts or file_path.suffix == ".pyc":
                continue
            if any(part.endswith(".egg-info") for part in file_path.parts):
                continue
            arcname = file_path.relative_to(src_root).as_posix()
            _write_entry(zf, arcname, file_path.read_bytes())

        metadata_lines = [
            "Metadata-Version: 2.1",
            f"Name: {name}",
            f"Version: {version}",
            f"Summary: {proj.get('description', '')}",
            f"Requires-Python: {proj.get('requires-python', '>=3.12')}",
        ]
        for dep in proj.get("dependencies", []):
            metadata_lines.append(f"Requires-Dist: {dep}")
        metadata_bytes = ("\n".join(metadata_lines) + "\n").encode("utf-8")
        _write_entry(zf, f"{dist_info}/METADATA", metadata_bytes)

        wheel_bytes = (
            b"Wheel-Version: 1.0\n"
            b"Generator: blastgraph-stdlib-wheel (1.0.0)\n"
            b"Root-Is-Purelib: true\n"
            b"Tag: py3-none-any\n"
        )
        _write_entry(zf, f"{dist_info}/WHEEL", wheel_bytes)

        scripts = proj.get("scripts", {})
        if scripts:
            ep_lines = ["[console_scripts]"]
            for k, v in sorted(scripts.items()):
                ep_lines.append(f"{k} = {v}")
            _write_entry(
                zf, f"{dist_info}/entry_points.txt", ("\n".join(ep_lines) + "\n").encode("utf-8")
            )

        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        for row in records:
            writer.writerow(row)
        writer.writerow((f"{dist_info}/RECORD", "", ""))
        rec_info = zipfile.ZipInfo(f"{dist_info}/RECORD", date_time=FIXED_ZIP_TIME)
        rec_info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(rec_info, buf.getvalue().encode("utf-8"))

    return wheel_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build pure-Python PEP 427 wheel using stdlib only."
    )
    parser.add_argument("project_dir", type=Path)
    parser.add_argument("--wheel-dir", type=Path, required=True)
    args = parser.parse_args()
    out = build_pure_wheel(args.project_dir.resolve(), args.wheel_dir.resolve())
    print(f"Built wheel: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
