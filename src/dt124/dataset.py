"""Download and prepare the CMU Enron release without extracting message files."""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import platform
import sys
import tarfile
import time
from datetime import datetime, timezone
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path, PurePosixPath
from typing import Iterator

from .features import _header_values, _thread_link_tokens, parse_eml

ENRON_URL = "https://www.cs.cmu.edu/~enron/enron_mail_20150507.tar.gz"
ENRON_VERSION = "CMU Enron Email Dataset, May 7 2015 release"
DEFAULT_MAX_MESSAGE_BYTES = 5 * 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_enron(destination: Path, download_url: str = ENRON_URL) -> dict:
    """Download the public CMU archive and write a retrieval/checksum manifest."""
    from urllib.request import Request, urlopen

    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".part")
    if destination.exists():
        raise FileExistsError(f"Archive already exists: {destination}; remove it explicitly to download again.")
    offset = partial.stat().st_size if partial.exists() else 0
    if not download_url.startswith("https://"):
        raise ValueError("Dataset download URL must use HTTPS.")
    headers = {"User-Agent": "DT124-educational-research/0.1"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    request = Request(download_url, headers=headers)
    digest = hashlib.sha256()
    if offset:
        with partial.open("rb") as existing:
            for chunk in iter(lambda: existing.read(1024 * 1024), b""):
                digest.update(chunk)
    byte_count = offset
    total_size = None
    last_progress = time.monotonic()
    with urlopen(request, timeout=60) as response:
        if offset and response.status != 206:
            offset = 0
            byte_count = 0
            digest = hashlib.sha256()
        response_length = response.headers.get("Content-Length")
        if response_length and response_length.isdigit():
            total_size = offset + int(response_length)
        mode = "ab" if offset else "wb"
        with partial.open(mode) as output:
            while chunk := response.read(128 * 1024):
                output.write(chunk)
                digest.update(chunk)
                byte_count += len(chunk)
                now = time.monotonic()
                if now - last_progress >= 5:
                    size_text = f"/{total_size:,} bytes" if total_size else " bytes"
                    sys.stdout.write(f"\rDownloaded {byte_count:,}{size_text}")
                    sys.stdout.flush()
                    last_progress = now
    if total_size is not None and byte_count != total_size:
        raise IOError(f"Incomplete archive: received {byte_count} of {total_size} bytes; rerun to resume.")
    if last_progress < time.monotonic():
        sys.stdout.write(f"\rDownloaded {byte_count:,} bytes\n")
        sys.stdout.flush()
    os.replace(partial, destination)
    manifest = {
        "dataset": "Enron Email Dataset",
        "version": ENRON_VERSION,
        "source_url": ENRON_URL,
        "download_url": download_url,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "archive_filename": destination.name,
        "archive_bytes": byte_count,
        "archive_sha256": digest.hexdigest(),
        "terms_note": "CMU distributes this as a research resource and requests privacy-sensitive use; the source page does not state a formal dataset license.",
        "source_page": "https://www.cs.cmu.edu/~enron/",
    }
    destination.with_name("dataset_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def _iter_directory_files(root: Path, read_limit: int) -> Iterator[tuple[str, int, bytes]]:
    root = root.resolve()
    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix().casefold()):
        if not path.is_file() or path.is_symlink():
            continue
        suffix = path.suffix.casefold()
        if suffix and suffix not in {".eml", ".txt"}:
            continue
        relative = path.relative_to(root).as_posix()
        size = path.stat().st_size
        if size > read_limit:
            yield relative, size, b""
            continue
        with path.open("rb") as stream:
            yield relative, size, stream.read(read_limit + 1)


def _iter_archive_files(path: Path, read_limit: int) -> Iterator[tuple[str, int, bytes]]:
    with tarfile.open(path, mode="r|gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            parts = PurePosixPath(member.name).parts
            suffix = PurePosixPath(member.name).suffix.casefold()
            is_candidate = any(part.casefold() == "maildir" for part in parts) and (
                not suffix or suffix in {".eml", ".txt"}
            )
            stream = archive.extractfile(member)
            if stream is None:
                continue
            with stream:
                if not is_candidate or member.size > read_limit:
                    # Drain sequentially in bounded chunks; tarfile's stream seek can
                    # allocate a huge buffer when it skips a large member.
                    while stream.read(1024 * 1024):
                        pass
                    if is_candidate:
                        yield member.name, member.size, b""
                    continue
                yield member.name, member.size, stream.read(read_limit + 1)


def _load_archive_manifest(source: Path) -> dict:
    manifest_path = source.parent / "dataset_manifest.json"
    if manifest_path.exists():
        try:
            return json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "dataset": "Enron Email Dataset",
        "version": ENRON_VERSION,
        "source_path": source.name,
        "archive_sha256": None,
        "retrieved_at_utc": None,
        "terms_note": "CMU distributes this as a research resource and requests privacy-sensitive use; the source page does not state a formal dataset license.",
        "source_page": "https://www.cs.cmu.edu/~enron/",
    }


class _UnionFind:
    """Resolve reply chains and subject fallback using only hashed tokens."""

    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, token: str) -> str:
        self.parent.setdefault(token, token)
        root = token
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[token] != token:
            next_token = self.parent[token]
            self.parent[token] = root
            token = next_token
        return root

    def union(self, left: str, right: str) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root == right_root:
            return
        first, second = sorted((left_root, right_root))
        self.parent[second] = first


def _write_connected_groups(unassigned_path: Path, features_path: Path, groups: _UnionFind) -> None:
    temporary_path = features_path.with_suffix(".grouped.tmp")
    with unassigned_path.open(encoding="utf-8") as source, temporary_path.open(
        "w", encoding="utf-8", newline="\n"
    ) as target:
        for line in source:
            record = json.loads(line)
            record.pop("thread_link_tokens", None)
            root = groups.find(record["dedup_key"])
            record["thread_group_id"] = hashlib.sha256(root.encode("ascii")).hexdigest()
            record["source_path"] = None
            target.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
    os.replace(temporary_path, features_path)
    if unassigned_path != features_path:
        unassigned_path.unlink(missing_ok=True)


def _read_header_and_hash(stream, size: int) -> tuple[bytes, str]:
    digest = hashlib.sha256()
    header = bytearray()
    header_complete = False
    remaining = size
    max_header_bytes = 1024 * 1024
    while remaining:
        chunk = stream.read(min(64 * 1024, remaining))
        if not chunk:
            break
        digest.update(chunk)
        remaining -= len(chunk)
        if not header_complete and len(header) < max_header_bytes:
            header.extend(chunk[: max_header_bytes - len(header)])
            positions = [position for marker in (b"\r\n\r\n", b"\n\n") if (position := header.find(marker)) >= 0]
            if positions:
                header = header[: min(positions)]
                header_complete = True
            elif len(header) >= max_header_bytes:
                header_complete = True
    return bytes(header), digest.hexdigest()


def _archive_message_members(archive: tarfile.TarFile):
    for member in archive:
        if not member.isfile():
            continue
        parts = PurePosixPath(member.name).parts
        suffix = PurePosixPath(member.name).suffix.casefold()
        if any(part.casefold() == "maildir" for part in parts) and (not suffix or suffix in {".eml", ".txt"}):
            yield member
        else:
            stream = archive.extractfile(member)
            if stream is not None:
                with stream:
                    while stream.read(1024 * 1024):
                        pass


def regroup_from_archive(archive_path: Path, features_path: Path, max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES) -> dict:
    """Rebuild leakage groups from the archive using header-only parsing and normalized subjects."""
    if not 0 < max_message_bytes <= DEFAULT_MAX_MESSAGE_BYTES:
        raise ValueError(f"max_message_bytes must be between 1 and {DEFAULT_MAX_MESSAGE_BYTES}.")
    provenance = _load_archive_manifest(archive_path)
    archive_sha256 = sha256_file(archive_path)
    expected_sha256 = provenance.get("archive_sha256")
    if expected_sha256 and expected_sha256.casefold() != archive_sha256:
        raise ValueError("Downloaded archive SHA-256 does not match dataset_manifest.json.")
    groups = _UnionFind()
    counters = {"candidate_messages": 0, "headers_parsed": 0, "oversize_skipped": 0}
    started = time.perf_counter()
    with tarfile.open(archive_path, mode="r|gz") as archive:
        for member in _archive_message_members(archive):
            counters["candidate_messages"] += 1
            stream = archive.extractfile(member)
            if stream is None:
                continue
            with stream:
                if member.size > max_message_bytes:
                    while stream.read(1024 * 1024):
                        pass
                    counters["oversize_skipped"] += 1
                    continue
                header_bytes, content_hash = _read_header_and_hash(stream, member.size)
            message = BytesHeaderParser(policy=policy.default).parsebytes(header_bytes + b"\r\n")
            message_ids = _header_values(message, "Message-ID")
            own_token = (
                hashlib.sha256(message_ids[0].strip().casefold().encode("utf-8", errors="replace")).hexdigest()
                if message_ids else hashlib.sha256(content_hash.encode("ascii")).hexdigest()
            )
            tokens = _thread_link_tokens(message, own_token)
            for token in tokens:
                groups.find(token)
            for token in tokens[1:]:
                groups.union(tokens[0], token)
            counters["headers_parsed"] += 1

    _write_connected_groups(features_path, features_path, groups)
    elapsed = time.perf_counter() - started
    output_hash = sha256_file(features_path)
    manifest_path = features_path.parent / "manifest.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest.update({
            "thread_grouping": "connected components of hashed Message-ID, References, In-Reply-To, Thread-Index and normalized Subject tokens",
            "thread_grouping_rebuilt_at_utc": datetime.now(timezone.utc).isoformat(),
            "grouping_archive_sha256": archive_sha256,
            "output_sha256": output_hash,
            "feature_output_bytes": features_path.stat().st_size,
        })
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {**counters, "elapsed_wall_seconds": round(elapsed, 6), "output_sha256": output_hash}


def prepare_dataset(
    source: Path,
    output: Path,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    max_messages: int | None = None,
) -> dict:
    """Create sanitized JSONL features and provenance; raw message bytes are never written."""
    source = source.resolve()
    output.mkdir(parents=True, exist_ok=True)
    features_path = output / "features.jsonl"
    if not 0 < max_message_bytes <= DEFAULT_MAX_MESSAGE_BYTES:
        raise ValueError(f"max_message_bytes must be between 1 and {DEFAULT_MAX_MESSAGE_BYTES}.")
    if max_messages is not None and max_messages <= 0:
        raise ValueError("max_messages must be positive when provided.")
    is_archive = source.is_file()
    manifest = _load_archive_manifest(source)
    if is_archive:
        actual_sha256 = sha256_file(source)
        expected_sha256 = manifest.get("archive_sha256")
        if expected_sha256 and expected_sha256.casefold() != actual_sha256:
            raise ValueError("Downloaded archive SHA-256 does not match dataset_manifest.json.")
        manifest["archive_sha256"] = actual_sha256
        manifest["archive_sha256_comparison"] = "matched_download_manifest" if expected_sha256 else "computed_locally_no_prior_checksum"
    else:
        manifest["archive_sha256_comparison"] = "carried_from_dataset_manifest_not_rechecked_against_directory"
    if is_archive:
        inputs = _iter_archive_files(source, max_message_bytes)
    elif source.is_dir():
        inputs = _iter_directory_files(source, max_message_bytes)
    else:
        raise FileNotFoundError(f"Dataset source not found: {source}")

    seen_content: set[str] = set()
    seen_message_ids: set[str] = set()
    groups = _UnionFind()
    unassigned_path = output / "features.unassigned.jsonl"
    counters = {
        "candidates": 0, "parsed": 0, "unique_messages": 0, "oversize_skipped": 0, "parse_errors": 0,
        "exact_duplicates_removed": 0, "message_id_duplicates_removed": 0,
        "with_authentication_headers": 0, "with_urls": 0, "with_attachment_metadata": 0,
    }
    raw_bytes_processed = 0
    start = time.perf_counter()
    with unassigned_path.open("w", encoding="utf-8", newline="\n") as output_stream:
        bounded_inputs = itertools.islice(inputs, max_messages) if max_messages is not None else inputs
        for relative, declared_size, data in bounded_inputs:
            counters["candidates"] += 1
            raw_bytes_processed += len(data)
            if declared_size > max_message_bytes or len(data) > max_message_bytes:
                counters["oversize_skipped"] += 1
                continue
            try:
                record = parse_eml(data)
            except Exception as exc:
                counters["parse_errors"] += 1
                continue
            counters["parsed"] += 1
            if record["content_sha256"] in seen_content:
                counters["exact_duplicates_removed"] += 1
                continue
            if record["dedup_key"] in seen_message_ids:
                counters["message_id_duplicates_removed"] += 1
                continue
            seen_content.add(record["content_sha256"])
            seen_message_ids.add(record["dedup_key"])
            counters["unique_messages"] += 1
            link_tokens = record["thread_link_tokens"]
            for token in link_tokens[1:]:
                groups.union(link_tokens[0], token)
            groups.find(link_tokens[0])
            output_stream.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
            auth = record["authentication"]
            if auth["authentication_results_header_count"] or auth["received_spf_header_count"]:
                counters["with_authentication_headers"] += 1
            if record["urls"]:
                counters["with_urls"] += 1
            if record["attachment_metadata"]:
                counters["with_attachment_metadata"] += 1

    _write_connected_groups(unassigned_path, features_path, groups)
    elapsed = time.perf_counter() - start
    manifest.update({
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_input": "archive" if is_archive else "directory",
        "max_message_bytes": max_message_bytes,
        "max_messages": max_messages,
        "deduplication": "exact content SHA-256 followed by normalized Message-ID digest",
        "thread_grouping": "connected components of hashed Message-ID, References, In-Reply-To, Thread-Index and normalized Subject tokens",
        "feature_output": "features.jsonl (sanitized metadata only)",
        "output_sha256": sha256_file(features_path),
        "feature_output_bytes": features_path.stat().st_size,
        "input_bytes_read": raw_bytes_processed,
        "elapsed_wall_seconds": round(elapsed, 6),
        "messages_per_second": round(counters["candidates"] / elapsed, 3) if elapsed else None,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or None,
        "logical_cpu_count": os.cpu_count(),
        "counts": counters,
        "coverage": {
            "parse_coverage": round(counters["parsed"] / counters["candidates"], 6) if counters["candidates"] else None,
            "authentication_header_rate": round(counters["with_authentication_headers"] / counters["unique_messages"], 6) if counters["unique_messages"] else None,
            "url_rate": round(counters["with_urls"] / counters["unique_messages"], 6) if counters["unique_messages"] else None,
            "attachment_metadata_rate": round(counters["with_attachment_metadata"] / counters["unique_messages"], 6) if counters["unique_messages"] else None,
        },
    })
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest
