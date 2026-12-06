"""Pack or verify a data-only context ZIP and expose its exact text snapshot.

Version 1 uses a manifest.json with schema "usbay.context-package.v1"
and a nonempty files list of lowercase context/*.md paths (nesting allowed).
The expected SHA-256 must come from outside the bundle. This is a local
integrity check. Returned text must be treated as untrusted input.
"""

import argparse
import hashlib
import hmac
import io
import json
import os
import re
import stat
import sys
import tempfile
import zipfile
import zlib
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = "usbay.context-package.v1"
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
MAX_MEMBERS = 64
_DIGEST = re.compile(r"[0-9a-f]{64}")
_COMPONENT = r"[a-z0-9][a-z0-9_-]*"
_CONTEXT_PATH = re.compile(rf"context/(?:{_COMPONENT}/)*{_COMPONENT}\.md")


class ContextPackageError(ValueError):
    """Reject the entire package before returning any context."""


@dataclass(frozen=True)
class ContextDocument:
    path: str
    sha256: str
    size_bytes: int
    text: str = field(repr=False)


@dataclass(frozen=True)
class ContextPackage:
    sha256: str
    documents: tuple[ContextDocument, ...]

    def inventory(self) -> dict:
        return {
            "schema": SCHEMA,
            "archive_sha256": self.sha256,
            "files": [
                {"path": doc.path, "sha256": doc.sha256, "size_bytes": doc.size_bytes}
                for doc in self.documents
            ],
        }


def _unique_object(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ContextPackageError("manifest_duplicate_field")
    return result


def _context_path(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 200 and bool(
        _CONTEXT_PATH.fullmatch(value)
    )


def _manifest_paths(raw: bytes) -> list[str]:
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except ContextPackageError:
        raise
    except (ValueError, RecursionError):
        raise ContextPackageError("package_malformed") from None
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"schema", "files"}
        or manifest["schema"] != SCHEMA
        or not isinstance(manifest["files"], list)
        or not manifest["files"]
        or not all(_context_path(path) for path in manifest["files"])
    ):
        raise ContextPackageError("manifest_invalid")
    paths = manifest["files"]
    if len(paths) != len(set(paths)):
        raise ContextPackageError("manifest_inventory_mismatch")
    return sorted(paths)


def _members(archive: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    members = archive.infolist()
    if len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > MAX_TOTAL_BYTES:
        raise ContextPackageError("package_size_invalid")
    result = {}
    for member in members:
        name = member.filename
        mode = member.external_attr >> 16
        if (
            name != member.orig_filename
            or name in result
            or (name != "manifest.json" and not _context_path(name))
            or member.external_attr & 0x10
            or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
            or mode & 0o7111
            or member.flag_bits & 1
            or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or member.file_size > MAX_MEMBER_BYTES
        ):
            raise ContextPackageError("package_member_invalid")
        result[name] = member
    if "manifest.json" not in result:
        raise ContextPackageError("manifest_missing")
    return result


def _read_member(archive: zipfile.ZipFile, member: zipfile.ZipInfo) -> bytes:
    with archive.open(member) as stream:
        payload = stream.read(member.file_size + 1)
    if len(payload) != member.file_size:
        raise ContextPackageError("package_member_size_mismatch")
    return payload


def inspect_zip(raw: bytes, *, expected_sha256: str) -> ContextPackage:
    """Read an immutable, size-bounded snapshot without extracting entries."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ARCHIVE_BYTES:
        raise ContextPackageError("package_size_invalid")
    if not isinstance(expected_sha256, str) or not _DIGEST.fullmatch(expected_sha256):
        raise ContextPackageError("expected_sha256_invalid")
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected_sha256):
        raise ContextPackageError("package_digest_mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = _members(archive)
            paths = _manifest_paths(_read_member(archive, members.pop("manifest.json")))
            if set(paths) != members.keys():
                raise ContextPackageError("manifest_inventory_mismatch")
            documents = []
            for path in paths:
                payload = _read_member(archive, members[path])
                text = payload.decode("utf-8")
                if any(ord(char) < 32 and char not in "\t\n\r" for char in text):
                    raise ContextPackageError("context_text_invalid")
                documents.append(
                    ContextDocument(path, hashlib.sha256(payload).hexdigest(), len(payload), text)
                )
    except ContextPackageError:
        raise
    except (ValueError, RecursionError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error):
        raise ContextPackageError("package_malformed") from None
    return ContextPackage(digest, tuple(documents))


def _file_snapshot(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink,
        metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def _read_folder_member(root: int, path: str) -> bytes:
    *parents, filename = path.split("/")
    with ExitStack() as stack:
        directory = root
        for component in parents:
            directory = os.open(
                component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory,
            )
            stack.callback(os.close, directory)
        before = os.stat(filename, dir_fd=directory, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_mode & 0o7111
            or before.st_nlink != 1
            or before.st_size > MAX_MEMBER_BYTES
        ):
            raise ContextPackageError("folder_member_invalid")
        fd = os.open(filename, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            snapshot = _file_snapshot(before)
            if snapshot != _file_snapshot(os.fstat(stream.fileno())):
                raise ContextPackageError("folder_member_changed")
            payload = stream.read(MAX_MEMBER_BYTES + 1)
            after = os.fstat(stream.fileno())
        if len(payload) != before.st_size or snapshot != _file_snapshot(after):
            raise ContextPackageError("folder_member_changed")
        return payload


def pack_folder(source: Path) -> tuple[bytes, ContextPackage]:
    """Snapshot only manifest-listed files and produce a canonical, verified ZIP."""
    buffer = io.BytesIO()
    try:
        with ExitStack() as stack:
            root = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, root)
            paths = _manifest_paths(_read_folder_member(root, "manifest.json"))
            if len(paths) >= MAX_MEMBERS:
                raise ContextPackageError("package_size_invalid")
            manifest = json.dumps({"schema": SCHEMA, "files": paths}, separators=(",", ":")).encode()
            total = len(manifest)
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(zipfile.ZipInfo("manifest.json"), manifest)
                for path in paths:
                    payload = _read_folder_member(root, path)
                    total += len(payload)
                    if total > MAX_TOTAL_BYTES:
                        raise ContextPackageError("package_size_invalid")
                    archive.writestr(zipfile.ZipInfo(path), payload)
    except OSError:
        raise ContextPackageError("folder_unreadable") from None
    raw = buffer.getvalue()
    return raw, inspect_zip(raw, expected_sha256=hashlib.sha256(raw).hexdigest())


def _publish_local_archive(raw: bytes, destination: Path) -> None:
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent) as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
            os.link(output.name, destination)
    except FileExistsError:
        raise ContextPackageError("archive_output_exists") from None
    except OSError:
        raise ContextPackageError("archive_output_unavailable") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pack a local context folder or verify a USBAY context ZIP.")
    parser.add_argument("source", type=Path, help="Context folder or ZIP")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--expected-sha256", help="Independently supplied archive digest")
    mode.add_argument("--pack-to", type=Path, help="Path for a new ZIP made from the folder")
    args = parser.parse_args(argv)
    try:
        if args.pack_to is not None:
            raw, package = pack_folder(args.source)
            _publish_local_archive(raw, args.pack_to)
        else:
            fd = os.open(args.source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ContextPackageError("archive_file_invalid")
                package = inspect_zip(
                    stream.read(MAX_ARCHIVE_BYTES + 1), expected_sha256=args.expected_sha256
                )
    except OSError:
        print("archive_unreadable", file=sys.stderr)
        return 2
    except ContextPackageError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(json.dumps(package.inventory(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
