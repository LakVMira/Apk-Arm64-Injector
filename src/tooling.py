from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Iterable, Optional


def find_java() -> Optional[Path]:
    return shutil.which("java")


def find_build_tool(name: str) -> Optional[Path]:
    found = shutil.which(name)
    if found:
        return Path(found)

    candidates = []
    if os.environ.get("ANDROID_HOME"):
        candidates.append(Path(os.environ["ANDROID_HOME"]) / "build-tools")
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "Android" / "Sdk" / "build-tools")
    candidates.append(Path(r"C:\Android\Sdk\build-tools"))

    for build_tools in candidates:
        if not build_tools.is_dir():
            continue
        for version_dir in sorted(build_tools.iterdir(), reverse=True):
            candidate = version_dir / name
            if candidate.is_file():
                return candidate
    return None


def find_keytool() -> Optional[Path]:
    found = shutil.which("keytool")
    if found:
        return Path(found)
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / "keytool.exe"
        if candidate.is_file():
            return candidate
    return None
