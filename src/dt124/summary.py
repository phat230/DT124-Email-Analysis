"""Aggregate sanitized feature records without retaining message content."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def summarize_features(features_path: Path, output_path: Path) -> dict:
    headers: Counter[str] = Counter()
    auth_headers: Counter[str] = Counter()
    auth_claims: Counter[str] = Counter()
    dkim_syntax: Counter[str] = Counter()
    url_properties: Counter[str] = Counter()
    url_schemes: Counter[str] = Counter()
    attachment_types: Counter[str] = Counter()
    attachment_extensions: Counter[str] = Counter()
    indicators: Counter[str] = Counter()
    groups: Counter[str] = Counter()
    parsed = 0
    url_total = 0
    attachment_total = 0
    digest = hashlib.sha256()
    with features_path.open("rb") as binary_stream:
        for chunk in iter(lambda: binary_stream.read(1024 * 1024), b""):
            digest.update(chunk)

    with features_path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number} in {features_path}.") from exc
            parsed += record.get("parse_status") == "ok"
            headers.update(record.get("headers", {}).get("present", []))
            auth = record.get("authentication", {})
            if auth.get("authentication_results_header_count"):
                auth_headers["authentication_results"] += 1
            if auth.get("received_spf_header_count"):
                auth_headers["received_spf"] += 1
            if auth.get("dkim_signature_header_count"):
                auth_headers["dkim_signature"] += 1
            if auth.get("claim_syntax_valid") is not None:
                auth_headers["claim_syntax_valid"] += bool(auth["claim_syntax_valid"])
                auth_headers["claim_syntax_invalid"] += not bool(auth["claim_syntax_valid"])
            for method in ("spf", "dkim", "dmarc"):
                claims = auth.get(f"{method}_claims", [])
                auth_claims[f"{method}_claims_present"] += bool(claims)
                for status in claims:
                    auth_claims[f"{method}:{status}"] += 1
            for item in auth.get("dkim_signature_syntax", []):
                dkim_syntax["valid" if item.get("syntax_valid") else "invalid"] += 1
            urls = record.get("urls", [])
            url_total += len(urls)
            for item in urls:
                url_schemes[item.get("scheme", "unknown")] += 1
                if item.get("host_is_ip"):
                    url_properties["ip_literal"] += 1
                if item.get("host_has_punycode"):
                    url_properties["punycode"] += 1
                if item.get("nonstandard_port"):
                    url_properties["nonstandard_port"] += 1
            attachments = record.get("attachment_metadata", [])
            attachment_total += len(attachments)
            for item in attachments:
                attachment_types[item.get("mime_type", "unknown")] += 1
                attachment_extensions[item.get("extension") or "(none)"] += 1
            indicators.update(record.get("safe_indicators", []))
            group = record.get("thread_group_id")
            if group:
                groups[group] += 1

    unique_groups = len(groups)
    top_groups = sorted(groups.items(), key=lambda row: (-row[1], row[0]))[:20]
    result = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "features_path": str(features_path),
        "features_sha256": digest.hexdigest(),
        "feature_bytes": features_path.stat().st_size,
        "unique_messages": parsed,
        "header_presence_counts": dict(sorted(headers.items())),
        "authentication_header_counts": dict(sorted(auth_headers.items())),
        "authentication_claim_counts": dict(sorted(auth_claims.items())),
        "dkim_signature_syntax_counts": dict(sorted(dkim_syntax.items())),
        "url_total": url_total,
        "url_scheme_counts": dict(sorted(url_schemes.items())),
        "url_property_counts": dict(sorted(url_properties.items())),
        "attachment_total": attachment_total,
        "attachment_mime_counts": dict(sorted(attachment_types.items())),
        "attachment_extension_counts": dict(sorted(attachment_extensions.items())),
        "safe_indicator_counts": dict(sorted(indicators.items())),
        "split_groups": {
            "count": unique_groups,
            "singleton_count": sum(size == 1 for size in groups.values()),
            "largest_group_size": max(groups.values(), default=0),
            "top_groups_by_size": [{"group_id_sha256": group, "message_count": size} for group, size in top_groups],
        },
        "privacy_note": "Aggregate counts and hashed group IDs only; raw email, full URLs, filenames and mailbox paths are not included.",
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result
