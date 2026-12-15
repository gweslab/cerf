from __future__ import annotations

import winreg
from pathlib import Path

LONGEST_PATH = 259
FILE_SYSTEM_KEY = r"SYSTEM\CurrentControlSet\Control\FileSystem"
TOO_LONG_TEXT = (
    "Woah you reached {longest} chars in {root} and you Windows will refuse paths "
    "longer than {limit} chars. We propose you variants how to fix this, you pick one that suits you:\n"
    "  1. Windows 10 1607 or later - turn on long paths. Run this as administrator:"
    "     reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem\" /v LongPathsEnabled "
    "/t REG_DWORD /d 1 /f\n"
    "  2. Map this folder to a drive letter and move your dev env there:\n"
    "     subst X: \"{root}\"\n"
    "     X:\n"
    "     python build.py\n"
    "  3. Ignore this with --ignore-max-path-error.\n"
    "have you seen this funny video? https://youtu.be/Vhh_GeBPOhs")


class PathLimitError(Exception):
    pass


def long_paths_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, FILE_SYSTEM_KEY) as key:
            value, _kind = winreg.QueryValueEx(key, "LongPathsEnabled")
    except FileNotFoundError:
        return False
    return value == 1


def check(root: Path, depth: int) -> None:
    longest = len(str(root)) + 1 + depth
    if longest <= LONGEST_PATH or long_paths_enabled():
        return
    raise PathLimitError(TOO_LONG_TEXT.format(longest=longest, root=root, limit=LONGEST_PATH))
