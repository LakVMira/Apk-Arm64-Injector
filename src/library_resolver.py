from __future__ import annotations

import hashlib
import json
import shutil
import urllib.parse
import zipfile
from pathlib import Path
from typing import Optional

import requests

from .apk_inspector import parse_elf


class ResolutionError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_index(index: str | Path) -> list[dict]:
    index_path = str(index)
    if index_path.lower().startswith("https://"):
        parsed = urllib.parse.urlparse(index_path)
        if parsed.scheme != "https":
            raise ResolutionError("Library index URLs must use HTTPS")
        response = requests.get(index_path, timeout=30)
        response.raise_for_status()
        data = response.json()
    else:
        path = Path(index_path)
        if not path.is_file():
            raise FileNotFoundError(path)
        data = json.loads(path.read_text(utf-8))

    entries = data.get("libraries", [])
    if not isinstance(entries, list):
        raise ResolutionError("library_index.json 'libraries' must be an array")
    return entries


def find_entry(entries: list[dict], soname: Optional[str], file_name: str) -> Optional[dict]:
    names = {soname, file_name} if soname else {file_name}
    for entry in entries:
        if entry.get("soname") in names:
            return entry
    return None


def _extract_member(artifact: Path, member: Optional[str]) -> bytes:
    if member:
        with zipfile.ZipFile(artifact) as archive:
            if member not in archive.namelist():
                raise ResolutionError(f"archive member not found: {member}")
            return archive.read(member)
    if artifact.suffix.lower() == ".so":
        return artifact.read_bytes()
    raise ResolutionError("archive_member is required unless the artifact is a .so file")


def verify_arm64(so_data: bytes, name: str, required_exports: list[str]) -> None:
    elf = parse_elf(so_data, name)
    if elf.elf_class != "ELFCLASS64" or elf.machine != "EM_AARCH64":
        raise ResolutionError(
            f"{name} is not ELF64 EM_AARCH64: got {elf.elf_class} {elf.machine}"
        )
    missing = [
        symbol for symbol in required_exports
        if symbol not in elf.exported_symbols
    ]
    if missing:
        raise ResolutionError(
            f"{name} is missing required exported symbols: {', '.join(missing)}"
        )


def resolve_entry(
    entry: dict,
    cache_dir: Path,
    source_arm32_exports: list[str],
) -> Path:
    download_url = entry.get("download_url")
    if not isinstance(download_url, str) or not download_url.lower().startswith("https://"):
        raise ResolutionError("download_url must be an HTTPS URL")
    sha256 = entry.get("sha256")
    if not isinstance(sha256, str) or len(sha256) != 64:
        raise ResolutionError("A 64-character sha256 is mandatory")
    try:
        int(sha256, 16)
    except ValueError as exc:
        raise ResolutionError("sha256 must be hexadecimal") from exc

    cache_dir.mkdir(parents=True, exist_ok=True)
    artifact = cache_dir / (entry.get("soname", "library").replace("/", "_") + ".artifact")
    if not artifact.exists():
        response = requests.get(download_url, timeout=60)
        response.raise_for_status()
        artifact.write_bytes(response.content)

    if sha256_file(artifact).lower() != sha256.lower():
        raise ResolutionError(f"SHA-256 mismatch for cached artifact: {artifact}")

    member = entry.get("archive_member")
    so_data = _extract_member(artifact, member)
    required = list(entry.get("required_exports", []))
    required.extend(
        symbol for symbol in source_arm32_exports
        if symbol.startswith(("Java_", "JNI_OnLoad"))
    )
    required = sorted(set(required))
    verify_arm64(so_data, entry.get("soname", "resolved.so"), required)

    output = cache_dir / f"{entry.get('soname', 'resolved.so')}"
    output.write_bytes(so_data)
    return output


def import_donor(
    donor_path: Path,
    required_exports: list[str],
    output_dir: Path,
    archive_member: Optional[str] = None,
) -> list[tuple[str, Path]]:
    if not donor_path.is_file():
        raise FileNotFoundError(donor_path)

    output_dir.mkdir(parents=True, exist_ok=True)
    suffix = donor_path.suffix.lower()
    if suffix == ".so":
        files = [(donor_path.name, donor_path)]
    elif suffix in (".apk", ".apks", ".xapk", ".zip", ".aar"):
        member_names = []
        with zipfile.ZipFile(donor_path) as archive:
            member_names = [
                name for name in archive.namelist()
                if name.endswith(".so") and "/arm64-v8a/" in "/" + name
            ]
            if archive_member:
                member_names = [archive_member] if archive_member in member_names else []
            files = []
            for name in member_names:
                destination = output_dir / Path(name).name
                destination.write_bytes(archive.read(name))
                files.append((name, destination))
    else:
        raise ResolutionError(f"Unsupported donor type: {suffix}")

    verified = []
    for original_name, path in files:
        verify_arm64(path.read_bytes(), original_name, required_exports)
        verified.append((original_name, path))
    return verified
