"""Count outer MIME markers in the Enron archive without decoding message bodies."""

from __future__ import annotations

import argparse
import json
import platform
import re
import tarfile
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from dt124.dataset import sha256_file


HEADER_LIMIT = 256 * 1024
FIELD = re.compile(rb"^(content-type|content-disposition):([^\r\n]*(?:\r?\n[ \t][^\r\n]*)*)",
                   re.IGNORECASE | re.MULTILINE)
FOLD = re.compile(rb"\r?\n[ \t]+")
FILENAME = re.compile(rb"(?:\A|;)\s*(?:file)?name(?:\*\d+\*?|\*)?\s*=")
MARKERS = (
    "content_type_present", "content_disposition_present", "multipart_content_type",
    "message_content_type", "encapsulated_message_content_type",
    "attachment_content_disposition", "filename_or_name_parameter",
)


def get_header(stream) -> tuple[bytes, bool]:
    lines = []
    seen = 0
    while seen < HEADER_LIMIT:
        line = stream.readline(HEADER_LIMIT - seen)
        if line in {b"\n", b"\r\n"}:
            return b"".join(lines), True
        if not line:
            break
        lines.append(line)
        seen += len(line)
    return b"".join(lines), False


def audit(path: Path) -> dict:
    counts = Counter({marker: 0 for marker in MARKERS})
    counts.update({"candidate_messages": 0, "headers_without_blank_separator": 0})
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            name = PurePosixPath(member.name)
            if not any(part.casefold() == "maildir" for part in name.parts):
                continue
            if name.suffix.casefold() not in {"", ".eml", ".txt"}:
                continue
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("Candidate archive member is unreadable.")
            with stream:
                header, separated = get_header(stream)
            counts["candidate_messages"] += 1
            counts["headers_without_blank_separator"] += int(not separated)
            found = set()
            for field, raw_value in FIELD.findall(header):
                value = FOLD.sub(b" ", raw_value).strip().lower()
                kind = value.split(b";", 1)[0].strip()
                if field.lower() == b"content-type":
                    found.add("content_type_present")
                    if kind.startswith(b"multipart/"):
                        found.add("multipart_content_type")
                    if kind.startswith(b"message/"):
                        found.add("message_content_type")
                    if kind in {b"message/rfc822", b"message/global"}:
                        found.add("encapsulated_message_content_type")
                else:
                    found.add("content_disposition_present")
                    if kind == b"attachment":
                        found.add("attachment_content_disposition")
                if FILENAME.search(value):
                    found.add("filename_or_name_parameter")
            counts.update(found)
    return dict(counts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    started = time.perf_counter()
    counts = audit(args.archive)
    result = {
        "archive": args.archive.name,
        "archive_sha256": sha256_file(args.archive),
        "method": "Streaming tar; inspect outer MIME header fields only, up to the first blank line or 256 KiB.",
        "marker_scope": "Case-insensitive standard header markers, without interpreting MIME payloads.",
        "counts": counts,
        "wall_seconds_including_sha256": time.perf_counter() - started,
        "python_version": platform.python_version(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
