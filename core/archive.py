"""ZIP extraction with limits. Sizes are counted while writing, not read from headers."""

import os
import stat
import zipfile

MAX_MEMBERS = 20_000
MAX_TOTAL_BYTES = 150 * 1024 * 1024
MAX_MEMBER_BYTES = 20 * 1024 * 1024
STUB_BYTES = 2 * 1024 * 1024
_CHUNK = 64 * 1024


class UnsafeArchive(ValueError):
    pass


def safe_extract(archive: zipfile.ZipFile, target_dir: str) -> None:
    root = os.path.realpath(target_dir)
    members = archive.infolist()
    if len(members) > MAX_MEMBERS:
        raise UnsafeArchive("ZIP has too many files")

    total = 0
    for info in members:
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or "\x00" in name or ".." in name.split("/") or ":" in name.split("/")[0]:
            raise UnsafeArchive("ZIP contains unsafe path")
        if stat.S_ISLNK(info.external_attr >> 16):
            continue  # never follow or create links
        if info.flag_bits & 0x1:
            raise UnsafeArchive("ZIP is password protected")
        destination = os.path.realpath(os.path.join(root, name))
        if destination != root and not destination.startswith(root + os.sep):
            raise UnsafeArchive("ZIP contains path traversal")
        if info.is_dir():
            os.makedirs(destination, exist_ok=True)
            continue

        written = 0
        try:
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with archive.open(info) as source, open(destination, "wb") as output:
                while chunk := source.read(_CHUNK):
                    written += len(chunk)
                    total += len(chunk)
                    if total > MAX_TOTAL_BYTES:
                        raise UnsafeArchive("ZIP expands to too much data")
                    if written > MAX_MEMBER_BYTES:
                        break  # oversized member (video, dataset): not source code
                    output.write(chunk)
        except (OSError, NotImplementedError) as exc:
            raise UnsafeArchive("Invalid ZIP") from exc
        if written > MAX_MEMBER_BYTES:
            # Keep a stub that is still over the scanner's limit, so the scanner reports the file as skipped
            os.truncate(destination, STUB_BYTES)
