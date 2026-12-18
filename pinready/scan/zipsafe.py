"""Zip reading with zip-bomb limits. Files are read in memory, never extracted."""

from __future__ import annotations

import io
import zipfile

MAX_UNCOMPRESSED = 500 * 1024 * 1024
MAX_ENTRIES = 50_000
MAX_ENTRY = 200 * 1024 * 1024
MAX_RATIO = 250


class UnsafeArchive(ValueError):
    pass


class SafeZip:
    def __init__(self, source, name: str = ""):
        if isinstance(source, (bytes, bytearray)):
            source = io.BytesIO(source)
        try:
            self.z = zipfile.ZipFile(source)
        except zipfile.BadZipFile as e:
            raise UnsafeArchive(f"not a valid zip archive: {e}") from e
        self.name = name
        infos = self.z.infolist()
        if len(infos) > MAX_ENTRIES:
            raise UnsafeArchive(f"archive has too many files ({len(infos):,})")
        total = sum(i.file_size for i in infos)
        if total > MAX_UNCOMPRESSED:
            raise UnsafeArchive(f"archive expands to {total:,} bytes (limit {MAX_UNCOMPRESSED:,})")
        self.infos = [i for i in infos if not i.is_dir()]
        self._by_name = {i.filename: i for i in self.infos}

    def names(self) -> list[str]:
        return [i.filename for i in self.infos]

    def size(self, name: str) -> int:
        return self._by_name[name].file_size

    def has(self, name: str) -> bool:
        return name in self._by_name

    def read(self, name: str, limit: int = MAX_ENTRY) -> bytes:
        info = self._by_name[name]
        if info.file_size > limit:
            raise UnsafeArchive(f"{name} is too large ({info.file_size:,} bytes)")
        if info.compress_size and info.file_size > 1_000_000 and info.file_size / info.compress_size > MAX_RATIO:
            raise UnsafeArchive(f"{name} has a suspicious compression ratio")
        with self.z.open(info) as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            raise UnsafeArchive(f"{name} is larger than declared")
        return data

    def close(self) -> None:
        self.z.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
