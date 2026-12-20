from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Callable, NamedTuple, Tuple

from json_files import read_json_or_none, write_json

MARKER_NAME = "cerf_source_patch.json"


class NewFile(NamedTuple):
    name: str
    destination: str


class SourceEdit(NamedTuple):
    file: str
    old: str
    new: str


class PatchError(Exception):
    pass


class SourcePatch(NamedTuple):
    directory: Path
    new_files: Tuple[NewFile, ...]
    edits: Tuple[SourceEdit, ...]

    def digest(self) -> str:
        sha = hashlib.sha256()
        for new_file in sorted(self.new_files):
            sha.update(new_file.name.encode("utf-8"))
            sha.update(new_file.destination.encode("utf-8"))
            sha.update((self.directory / new_file.name).read_bytes())
        sha.update(repr(self.edits).encode("utf-8"))
        return sha.hexdigest()

    def prepare(self, source: Path, unpack: Callable[[], None]) -> None:
        wanted = {"patch": self.digest()}
        if read_json_or_none(source / MARKER_NAME) == wanted:
            return
        if source.exists():
            shutil.rmtree(str(source))
        unpack()
        for new_file in self.new_files:
            shutil.copy2(str(self.directory / new_file.name), str(source / new_file.destination))
        for edit in self.edits:
            target = source / edit.file
            text = target.read_bytes().decode("utf-8")
            found = text.count(edit.old)
            if found != 1:
                raise PatchError("{}: expected one match of the patched text, found {}".format(edit.file, found))
            target.write_bytes(text.replace(edit.old, edit.new).encode("utf-8"))
        write_json(source / MARKER_NAME, wanted)
