"""Extract privacy-conscious, non-executable metadata from an email message."""

from __future__ import annotations

import hashlib
import ipaddress
import base64
import binascii
import math
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

AUTH_STATUS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy", "bestguesspass", "unknown"}
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([A-Za-z][A-Za-z-]*)\b", re.I)
SPF_RE = re.compile(r"^\s*([A-Za-z][A-Za-z-]*)\b", re.I)
URL_RE = re.compile(r"(?i)(?:https?|hxxps?)://[^\s<>\"']+|www\.[^\s<>\"']+")
TRAILING_URL_PUNCTUATION = ".,;:!?)]}"
RISKY_EXTENSIONS = {
    ".ade", ".adp", ".bat", ".cmd", ".com", ".cpl", ".hta", ".iso", ".js",
    ".jse", ".lnk", ".msi", ".ps1", ".scr", ".vbe", ".vbs", ".wsf", ".wsh",
    ".exe", ".dll",
}


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _header_values(message: Any, name: str) -> list[str]:
    return [str(value) for value in message.get_all(name, [])]


def _address_domains(values: list[str]) -> list[str]:
    found: set[str] = set()
    for _display_name, address in getaddresses(values):
        if "@" not in address:
            continue
        domain = address.rsplit("@", 1)[1].strip().strip(".>").casefold()
        if domain:
            try:
                domain = domain.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            found.add(domain)
    return sorted(found)


def _dkim_signature_summary(raw: str) -> dict[str, Any]:
    """Check DKIM-Signature tag syntax without DNS or cryptographic verification."""
    tags: dict[str, str] = {}
    malformed = False
    for item in raw.split(";"):
        if not item.strip():
            continue
        match = re.fullmatch(r"\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*?)\s*", item, re.S)
        if not match:
            malformed = True
            continue
        key, value = match.group(1).casefold(), match.group(2).strip()
        if key in tags:
            malformed = True
        tags[key] = value

    required = {"v", "a", "b", "bh", "d", "h", "s"}
    missing = sorted(required - set(tags))
    invalid: list[str] = []
    if tags.get("v") != "1":
        invalid.append("v")
    for tag in ("a", "b", "bh", "d", "h", "s"):
        if tag in tags and not tags[tag]:
            invalid.append(tag)
    if "a" in tags and not re.fullmatch(r"[A-Za-z0-9-]+", tags["a"]):
        invalid.append("a")
    if "d" in tags and ("." not in tags["d"] or any(ch.isspace() for ch in tags["d"])):
        invalid.append("d")
    if "s" in tags and not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", tags["s"]):
        invalid.append("s")
    if "h" in tags and "from" not in {field.strip().casefold() for field in tags["h"].split(":")}:
        invalid.append("h")
    for tag in ("b", "bh"):
        if tag in tags:
            compact = re.sub(r"\s+", "", tags[tag])
            try:
                if not compact or not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", compact):
                    raise ValueError("invalid base64 syntax")
                base64.b64decode(compact, validate=True)
            except (ValueError, binascii.Error):
                invalid.append(tag)
    invalid = sorted(set(invalid))
    return {
        "syntax_valid": not malformed and not missing and not invalid,
        "required_tags_missing": missing,
        "invalid_tags": invalid,
        "duplicate_or_malformed_tag": malformed,
        "cryptographic_signature_verified": False,
    }


def _claimed_authentication(message: Any) -> dict[str, Any]:
    results: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    auth_headers = _header_values(message, "Authentication-Results")
    syntax_valid = True
    parsed_claim_count = 0
    unrecognized_claim_count = 0
    for raw in auth_headers:
        matches = AUTH_RE.findall(raw)
        if not matches:
            syntax_valid = False
        for method, status in matches:
            parsed_claim_count += 1
            status = status.casefold()
            if status not in AUTH_STATUS:
                status = "unrecognized"
                syntax_valid = False
                unrecognized_claim_count += 1
            results[method.casefold()].append(status)
    received_spf = _header_values(message, "Received-SPF")
    for raw in received_spf:
        match = SPF_RE.search(raw)
        if not match:
            syntax_valid = False
            continue
        parsed_claim_count += 1
        status = match.group(1).casefold()
        if status not in AUTH_STATUS:
            status = "unrecognized"
            syntax_valid = False
            unrecognized_claim_count += 1
        results["spf"].append(status)

    dkim_signatures = [_dkim_signature_summary(raw) for raw in _header_values(message, "DKIM-Signature")]

    return {
        "spf_claims": results["spf"],
        "dkim_claims": results["dkim"],
        "dmarc_claims": results["dmarc"],
        "authentication_results_header_count": len(auth_headers),
        "received_spf_header_count": len(received_spf),
        "dkim_signature_header_count": len(dkim_signatures),
        "dkim_signature_syntax": dkim_signatures,
        "parsed_claim_count": parsed_claim_count,
        "unrecognized_claim_count": unrecognized_claim_count,
        "claim_syntax_valid": syntax_valid if auth_headers or received_spf else None,
        "claims_are_cryptographically_verified": False,
    }


def _normalize_url(candidate: str) -> dict[str, Any] | None:
    candidate = candidate.rstrip(TRAILING_URL_PUNCTUATION)
    candidate = re.sub(r"(?i)^hxxps://", "https://", candidate)
    candidate = re.sub(r"(?i)^hxxp://", "http://", candidate)
    candidate = candidate.replace("[.]", ".").replace("(.)", ".")
    if candidate.casefold().startswith("www."):
        candidate = "http://" + candidate
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        if not host:
            return None
        host = host.rstrip(".").casefold()
        host = host.encode("idna").decode("ascii")
        port = parsed.port
    except (ValueError, UnicodeError):
        return None

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    labels = host.split(".")
    return {
        "scheme": parsed.scheme.casefold(),
        "host": host,
        "host_is_ip": is_ip,
        "host_has_punycode": "xn--" in host,
        "host_label_count": len(labels),
        "longest_host_label_length": max((len(label) for label in labels), default=0),
        "nonstandard_port": port is not None and port not in {80, 443},
        "url_length": len(candidate),
    }


def _partition_mime_parts(message: Any) -> tuple[list[Any], list[Any]]:
    """Separate body text from attachment roots without descending into attachments."""
    body_parts = []
    attachment_parts = []
    pending = [message]
    while pending:
        part = pending.pop()
        is_attachment = part.get_content_disposition() == "attachment" or part.get_filename() is not None
        if is_attachment or part.get_content_type() in {"message/rfc822", "message/global"}:
            attachment_parts.append(part)
        elif part.get_content_maintype() == "multipart" and part.is_multipart():
            pending.extend(reversed(list(part.iter_parts())))
        elif part.get_content_maintype() == "text" and not part.is_multipart():
            body_parts.append(part)
    return body_parts, attachment_parts


def _body_text_parts(parts: list[Any]):
    for part in parts:
        try:
            content = part.get_content()
        except (LookupError, UnicodeError, TypeError, AttributeError):
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                content = payload.decode(charset, errors="replace")
            except LookupError:
                content = payload.decode("utf-8", errors="replace")
        if isinstance(content, str):
            yield content[:2_000_000]


def _extract_urls(parts: list[Any]) -> list[dict[str, Any]]:
    urls: dict[tuple[str, str], dict[str, Any]] = {}
    for text in _body_text_parts(parts):
        # Normalize common defanging before extraction; no request is ever sent.
        searchable = text.replace("[.]", ".").replace("(.)", ".")
        for match in URL_RE.findall(searchable):
            indicator = _normalize_url(match)
            if indicator:
                urls[(indicator["scheme"], indicator["host"])] = indicator
    return [urls[key] for key in sorted(urls)]


def _attachment_metadata(parts: list[Any]) -> list[dict[str, Any]]:
    metadata: list[dict[str, Any]] = []
    for part in parts:
        disposition = part.get_content_disposition() or "inline"
        filename = part.get_filename()
        # Deliberately do not call get_payload(decode=True), extract, open, or scan the file.
        extension = ""
        if filename:
            leaf = re.split(r"[/\\]", str(filename))[-1]
            match = re.search(r"(\.[A-Za-z0-9]{1,12})$", leaf)
            if match:
                extension = match.group(1).casefold()
        declared_size = part.get("Content-Length")
        try:
            declared_size = int(declared_size) if declared_size is not None else None
            if declared_size is not None and declared_size < 0:
                declared_size = None
        except (TypeError, ValueError):
            declared_size = None
        metadata.append({
            "mime_type": part.get_content_type().casefold(),
            "disposition": disposition,
            "extension": extension,
            "declared_size_bytes": declared_size,
            "filename_present": filename is not None,
            "double_extension": bool(filename and len(re.findall(r"\.[A-Za-z0-9]{1,12}", str(filename))) > 1),
        })
    return metadata


def _thread_link_tokens(message: Any, own_message_token: str) -> list[str]:
    """Return hashed message/reference tokens; dataset preparation resolves components."""
    tokens = {own_message_token}
    raw_references = _header_values(message, "References") + _header_values(message, "In-Reply-To")
    for raw in raw_references:
        for message_id in re.findall(r"<[^>]+>", raw):
            tokens.add(_sha256(message_id.strip().casefold().encode("utf-8", errors="replace")))
    thread_index = message.get("Thread-Index")
    if thread_index:
        root = str(thread_index).strip()[:44].casefold()
        tokens.add(_sha256(root.encode("utf-8", errors="replace")))
    subjects = _header_values(message, "Subject")
    if subjects:
        subject = " ".join(subjects[0].casefold().split())[:2048]
        subject = re.sub(r"^(?:(?:re|fw|fwd|aw|sv)\s*:\s*)+", "", subject).strip()
        if subject:
            tokens.add(_sha256(("subject:" + subject).encode("utf-8", errors="replace")))
    return sorted(tokens)


def parse_eml(data: bytes) -> dict[str, Any]:
    """Parse an EML byte string and return only derived, sanitized metadata."""
    content_hash = _sha256(data)
    message = BytesParser(policy=policy.default).parsebytes(data)
    from_domains = _address_domains(_header_values(message, "From"))
    reply_domains = _address_domains(_header_values(message, "Reply-To"))
    return_domains = _address_domains(_header_values(message, "Return-Path"))
    recipient_domains = _address_domains(
        _header_values(message, "To") + _header_values(message, "Cc") + _header_values(message, "Bcc")
    )

    date_values = _header_values(message, "Date")
    date_valid = False
    if date_values:
        try:
            date_valid = parsedate_to_datetime(date_values[0]) is not None
        except (TypeError, ValueError, OverflowError):
            date_valid = False

    subject_values = _header_values(message, "Subject")
    auth = _claimed_authentication(message)
    body_parts, attachment_parts = _partition_mime_parts(message)
    urls = _extract_urls(body_parts)
    attachments = _attachment_metadata(attachment_parts)
    risky_attachments = [a for a in attachments if a["extension"] in RISKY_EXTENSIONS]
    mismatched_reply = bool(from_domains and reply_domains and set(from_domains).isdisjoint(reply_domains))

    indicators: list[str] = []
    if any(status in {"fail", "softfail", "permerror", "temperror"} for status in auth["spf_claims"]):
        indicators.append("claimed_spf_failure")
    if any(status in {"fail", "permerror", "temperror"} for status in auth["dkim_claims"]):
        indicators.append("claimed_dkim_failure")
    if auth["claim_syntax_valid"] is False:
        indicators.append("authentication_claim_syntax_invalid")
    if any(not item["syntax_valid"] for item in auth["dkim_signature_syntax"]):
        indicators.append("dkim_signature_syntax_invalid")
    if mismatched_reply:
        indicators.append("reply_to_domain_mismatch")
    if any(url["host_is_ip"] or url["host_has_punycode"] or url["nonstandard_port"] for url in urls):
        indicators.append("unusual_url_metadata")
    if risky_attachments:
        indicators.append("risky_attachment_extension")

    message_ids = _header_values(message, "Message-ID")
    dedup_key = (
        _sha256(message_ids[0].strip().casefold().encode("utf-8", errors="replace"))
        if message_ids else _sha256(content_hash.encode("ascii"))
    )
    return {
        "content_sha256": content_hash,
        "dedup_key": dedup_key,
        "thread_link_tokens": _thread_link_tokens(message, dedup_key),
        "parse_status": "ok",
        "headers": {
            "present": sorted(name.lower() for name in {
                "From", "To", "Cc", "Bcc", "Reply-To", "Return-Path", "Subject", "Date",
                "Message-ID", "References", "In-Reply-To", "Thread-Index", "Received",
                "Authentication-Results", "Received-SPF", "DKIM-Signature",
            } if message.get_all(name, [])),
            "from_domains": from_domains,
            "reply_to_domains": reply_domains,
            "return_path_domains": return_domains,
            "recipient_domain_count": len(recipient_domains),
            "received_hop_count": len(_header_values(message, "Received")),
            "subject_present": bool(subject_values),
            "subject_length": len(subject_values[0]) if subject_values else 0,
            "date_present": bool(date_values),
            "date_syntax_valid": date_valid,
            "message_id_present": bool(_header_values(message, "Message-ID")),
        },
        "authentication": auth,
        "urls": urls,
        "attachment_metadata": attachments,
        "safe_indicators": indicators,
    }


LEGACY_FEATURE_NAMES = (
    "url_count", "unique_url_host_count", "ip_url_count", "punycode_url_count",
    "nonstandard_port_url_count", "spf_claim_fail_count", "dkim_claim_fail_count",
    "auth_header_present", "reply_to_domain_mismatch", "risky_attachment_count",
    "double_extension_count", "received_hop_count", "sender_domain_count",
    "authentication_claim_syntax_invalid", "dkim_signature_invalid_count",
)

FEATURE_NAMES = (
    "url_count_log1p", "unique_url_host_count_log1p", "url_present",
    "ip_url_ratio", "punycode_url_ratio", "nonstandard_port_url_ratio", "https_url_ratio",
    "url_host_length_mean", "url_host_length_max", "url_host_label_count_mean",
    "url_host_longest_label_max", "url_host_digit_ratio", "url_host_hyphen_ratio",
    "spf_claim_fail_count_log1p", "dkim_claim_fail_count_log1p", "dmarc_claim_fail_count_log1p",
    "auth_header_present", "auth_claim_syntax_invalid", "dkim_signature_invalid_count_log1p",
    "reply_to_domain_mismatch", "return_path_domain_mismatch", "reply_to_present", "return_path_present",
    "received_hop_count_log1p", "sender_domain_count_log1p", "recipient_domain_count_log1p",
    "subject_present", "subject_length_log1p", "date_syntax_invalid",
    "attachment_present", "attachment_count_log1p", "risky_attachment_count_log1p",
    "double_extension_count_log1p",
)


def feature_vector(record: dict[str, Any]) -> list[float]:
    urls = record.get("urls", [])
    auth = record.get("authentication", {})
    headers = record.get("headers", {})
    attachments = record.get("attachment_metadata", [])
    url_hosts = [str(url.get("host", "")) for url in urls if url.get("host")]
    host_characters = "".join(url_hosts)
    risky_count = sum(item.get("extension") in RISKY_EXTENSIONS for item in attachments)
    double_extension_count = sum(bool(item.get("double_extension")) for item in attachments)
    dmarc_fail_count = sum(status in {"fail", "permerror", "temperror"} for status in auth.get("dmarc_claims", []))
    declared_auth_present = bool(auth.get("authentication_results_header_count") or auth.get("received_spf_header_count"))
    return_path_domains = headers.get("return_path_domains", [])
    from_domains = headers.get("from_domains", [])
    return_path_mismatch = bool(from_domains and return_path_domains and set(from_domains).isdisjoint(return_path_domains))
    url_count = len(urls)
    ratio_denominator = url_count or 1
    host_count = len(url_hosts)
    host_lengths = [len(host) for host in url_hosts]
    label_counts = [len(host.split(".")) for host in url_hosts]
    longest_labels = [max((len(label) for label in host.split(".")), default=0) for host in url_hosts]
    return [
        math.log1p(url_count),
        math.log1p(len(set(url_hosts))),
        float(bool(url_count)),
        sum(bool(url.get("host_is_ip")) for url in urls) / ratio_denominator,
        sum(bool(url.get("host_has_punycode")) for url in urls) / ratio_denominator,
        sum(bool(url.get("nonstandard_port")) for url in urls) / ratio_denominator,
        sum(url.get("scheme") == "https" for url in urls) / ratio_denominator,
        sum(host_lengths) / host_count if host_count else 0.0,
        float(max(host_lengths, default=0)),
        sum(label_counts) / host_count if host_count else 0.0,
        float(max(longest_labels, default=0)),
        sum(character.isdigit() for character in host_characters) / len(host_characters) if host_characters else 0.0,
        sum(character == "-" for character in host_characters) / len(host_characters) if host_characters else 0.0,
        math.log1p(sum(status in {"fail", "softfail", "permerror", "temperror"} for status in auth.get("spf_claims", []))),
        math.log1p(sum(status in {"fail", "permerror", "temperror"} for status in auth.get("dkim_claims", []))),
        math.log1p(dmarc_fail_count),
        float(declared_auth_present),
        float(auth.get("claim_syntax_valid") is False),
        math.log1p(sum(not item["syntax_valid"] for item in auth.get("dkim_signature_syntax", []))),
        float("reply_to_domain_mismatch" in record.get("safe_indicators", [])),
        float(return_path_mismatch),
        float(bool(headers.get("reply_to_domains"))),
        float(bool(return_path_domains)),
        math.log1p(headers.get("received_hop_count", 0)),
        math.log1p(len(from_domains)),
        math.log1p(headers.get("recipient_domain_count", 0)),
        float(bool(headers.get("subject_present"))),
        math.log1p(headers.get("subject_length", 0)),
        float(bool(headers.get("date_present") and not headers.get("date_syntax_valid"))),
        float(bool(attachments)),
        math.log1p(len(attachments)),
        math.log1p(risky_count),
        math.log1p(double_extension_count),
    ]


def feature_vector_v1(record: dict[str, Any]) -> list[float]:
    """Reproduce the interim-report feature vector for a paired v1/v2 comparison."""
    urls = record.get("urls", [])
    auth = record.get("authentication", {})
    headers = record.get("headers", {})
    attachments = record.get("attachment_metadata", [])
    return [
        float(len(urls)),
        float(len({url["host"] for url in urls})),
        float(sum(bool(url.get("host_is_ip")) for url in urls)),
        float(sum(bool(url.get("host_has_punycode")) for url in urls)),
        float(sum(bool(url.get("nonstandard_port")) for url in urls)),
        float(sum(status in {"fail", "softfail", "permerror", "temperror"} for status in auth.get("spf_claims", []))),
        float(sum(status in {"fail", "permerror", "temperror"} for status in auth.get("dkim_claims", []))),
        float(bool(auth.get("authentication_results_header_count") or auth.get("received_spf_header_count"))),
        float("reply_to_domain_mismatch" in record.get("safe_indicators", [])),
        float(sum(item.get("extension") in RISKY_EXTENSIONS for item in attachments)),
        float(sum(bool(item.get("double_extension")) for item in attachments)),
        float(headers.get("received_hop_count", 0)),
        float(len(headers.get("from_domains", []))),
        float(auth.get("claim_syntax_valid") is False),
        float(sum(not item["syntax_valid"] for item in auth.get("dkim_signature_syntax", []))),
    ]


def baseline_prediction(record: dict[str, Any]) -> int:
    """Fixed, transparent rule: any one of the listed metadata signals is positive."""
    return int(any(name in record.get("safe_indicators", []) for name in (
        "claimed_spf_failure", "claimed_dkim_failure", "reply_to_domain_mismatch",
        "authentication_claim_syntax_invalid", "dkim_signature_syntax_invalid",
        "unusual_url_metadata", "risky_attachment_extension",
    )))
