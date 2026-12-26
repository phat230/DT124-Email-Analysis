import json
import io
import tarfile
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from dt124.dataset import prepare_dataset
from dt124.features import FEATURE_NAMES, LEGACY_FEATURE_NAMES, baseline_prediction, feature_vector, feature_vector_v1, parse_eml
from dt124.summary import summarize_features


MESSAGE = b"""From: Alice <alice@example.org>\r
To: Bob <bob@enron.com>\r
Reply-To: Alice <alice@different.example>\r
Date: Mon, 01 Jan 2001 12:00:00 +0000\r
Message-ID: <one@example.org>\r
Authentication-Results: mx.example; spf=fail smtp.mailfrom=example.org; dkim=pass header.d=example.org\r
Received-SPF: fail (mx.example: SPF check failed)\r
MIME-Version: 1.0\r
Content-Type: multipart/mixed; boundary=BOUNDARY\r
\r
--BOUNDARY\r
Content-Type: text/plain; charset=utf-8\r
\r
Please review https://login.example.net/account?token=secret#fragment and www[.]xn--eample-9ua.test.\r
--BOUNDARY\r
Content-Type: application/octet-stream; name=invoice.pdf.exe\r
Content-Disposition: attachment; filename="C:\\private\\invoice.pdf.exe"\r
Content-Transfer-Encoding: base64\r
\r\n+U0VDUkVUX0FUVEFDSE1FTlRfQllURVM=\r\n+--BOUNDARY--\r
"""


class FeatureTests(unittest.TestCase):
    def test_headers_auth_claims_and_thread_ids_are_sanitized(self):
        result = parse_eml(MESSAGE)
        self.assertEqual(result["parse_status"], "ok")
        self.assertEqual(result["authentication"]["spf_claims"], ["fail", "fail"])
        self.assertEqual(result["authentication"]["dkim_claims"], ["pass"])
        self.assertFalse(result["authentication"]["claims_are_cryptographically_verified"])
        self.assertEqual(result["headers"]["from_domains"], ["example.org"])
        serialized = json.dumps(result)
        self.assertNotIn("alice@", serialized)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("one@example.org", serialized)

    def test_dkim_field_syntax_is_checked_without_crypto_verification(self):
        valid_signature = (
            b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=mail; "
            b"h=from:to; bh=YWJjZA==; b=YWJjZA==\r\n"
        )
        valid = parse_eml(b"From: a@example.org\r\n" + valid_signature + b"\r\nbody\r\n")
        self.assertTrue(valid["authentication"]["dkim_signature_syntax"][0]["syntax_valid"])
        self.assertFalse(valid["authentication"]["dkim_signature_syntax"][0]["cryptographic_signature_verified"])

        invalid = parse_eml(b"From: a@example.org\r\nDKIM-Signature: v=7; b=bad;\r\n\r\nbody\r\n")
        summary = invalid["authentication"]["dkim_signature_syntax"][0]
        self.assertFalse(summary["syntax_valid"])
        self.assertIn("bh", summary["required_tags_missing"])

    def test_url_extraction_outputs_only_safe_host_indicators(self):
        result = parse_eml(MESSAGE)
        hosts = {item["host"] for item in result["urls"]}
        self.assertIn("login.example.net", hosts)
        self.assertIn("www.xn--eample-9ua.test", hosts)
        serialized = json.dumps(result["urls"])
        self.assertNotIn("token=secret", serialized)
        self.assertNotIn("/account", serialized)
        self.assertNotIn("#fragment", serialized)

    def test_attachment_metadata_does_not_expose_name_or_payload(self):
        result = parse_eml(MESSAGE)
        self.assertEqual(len(result["attachment_metadata"]), 1)
        attachment = result["attachment_metadata"][0]
        self.assertEqual(attachment["extension"], ".exe")
        self.assertTrue(attachment["double_extension"])
        self.assertNotIn("filename", attachment)
        serialized = json.dumps(result["attachment_metadata"])
        self.assertNotIn("invoice", serialized)
        self.assertNotIn("SECRET_ATTACHMENT_BYTES", serialized)
        self.assertIn("risky_attachment_extension", result["safe_indicators"])

    def test_attachment_branches_supply_only_root_metadata(self):
        outer = EmailMessage()
        outer.set_content("Body https://body.example")
        forwarded = EmailMessage()
        forwarded.set_content("Forwarded https://forwarded.example")
        forwarded.add_attachment(b"nested fixture", maintype="application", subtype="octet-stream",
                                 filename="nested.exe")
        outer.add_attachment(forwarded, filename="forwarded.eml")
        outer.add_attachment(forwarded)
        del outer.get_payload()[-1]["Content-Disposition"]
        bundle = EmailMessage()
        bundle.set_content("Bundle https://bundle.example")
        bundle.make_mixed()
        bundle.add_header("Content-Disposition", "attachment", filename="bundle.mime")
        outer.attach(bundle)

        result = parse_eml(outer.as_bytes())
        self.assertEqual([item["host"] for item in result["urls"]], ["body.example"])
        self.assertEqual(
            [(item["mime_type"], item["extension"], item["disposition"]) for item in result["attachment_metadata"]],
            [("message/rfc822", ".eml", "attachment"), ("message/rfc822", "", "inline"),
             ("multipart/mixed", ".mime", "attachment")],
        )
        self.assertNotIn("risky_attachment_extension", result["safe_indicators"])

    def test_baseline_and_feature_vector_are_deterministic(self):
        result = parse_eml(MESSAGE)
        self.assertEqual(baseline_prediction(result), 1)
        vector = feature_vector(result)
        self.assertEqual(len(vector), len(FEATURE_NAMES))
        self.assertTrue(all(isinstance(value, float) for value in vector))
        self.assertEqual(len(feature_vector_v1(result)), len(LEGACY_FEATURE_NAMES))

    def test_duplicate_messages_are_removed_without_persisting_source_path(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "maildir"
            root.mkdir()
            (root / "1").write_bytes(MESSAGE)
            (root / "2").write_bytes(MESSAGE)
            output = Path(temp_dir) / "processed"
            manifest = prepare_dataset(root, output)
            rows = [json.loads(line) for line in (output / "features.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(manifest["counts"]["exact_duplicates_removed"], 1)
            self.assertIsNone(rows[0]["source_path"])
            self.assertEqual(manifest["coverage"]["parse_coverage"], 1.0)

    def test_archive_is_read_without_extracting_and_honors_message_limit(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            archive_path = Path(temp_dir) / "enron.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                for name, payload in (("bundle/maildir/user/inbox/1", MESSAGE), ("bundle/not_maildir/readme.txt", b"skip")):
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
            output = Path(temp_dir) / "features"
            manifest = prepare_dataset(archive_path, output, max_message_bytes=1024 * 1024, max_messages=1)
            self.assertEqual(manifest["counts"]["candidates"], 1)
            self.assertEqual(manifest["counts"]["parsed"], 1)
            self.assertFalse((Path(temp_dir) / "bundle").exists())

    def test_oversized_archive_member_is_skipped_before_read(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            archive_path = Path(temp_dir) / "enron.tar.gz"
            payload = b"x" * 4096
            with tarfile.open(archive_path, "w:gz") as archive:
                info = tarfile.TarInfo("maildir/user/inbox/large")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            manifest = prepare_dataset(archive_path, Path(temp_dir) / "processed", max_message_bytes=1024)
            self.assertEqual(manifest["counts"]["oversize_skipped"], 1)
            self.assertEqual(manifest["counts"]["parsed"], 0)

    def test_oversized_message_is_skipped_and_reported(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "maildir"
            root.mkdir()
            (root / "large.eml").write_bytes(MESSAGE)
            manifest = prepare_dataset(root, Path(temp_dir) / "processed", max_message_bytes=10)
            self.assertEqual(manifest["counts"]["oversize_skipped"], 1)
            self.assertEqual(manifest["coverage"]["parse_coverage"], 0.0)

    def test_multihop_in_reply_to_chain_stays_in_one_group(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "maildir"
            root.mkdir()
            messages = {
                "1": b"Message-ID: <root@example.org>\r\n\r\nroot\r\n",
                "2": b"Message-ID: <reply1@example.org>\r\nIn-Reply-To: <root@example.org>\r\n\r\nreply one\r\n",
                "3": b"Message-ID: <reply2@example.org>\r\nIn-Reply-To: <reply1@example.org>\r\n\r\nreply two\r\n",
            }
            for name, message in messages.items():
                (root / name).write_bytes(message)
            output = Path(temp_dir) / "processed"
            prepare_dataset(root, output)
            rows = [json.loads(line) for line in (output / "features.jsonl").read_text().splitlines()]
            self.assertEqual(len({row["thread_group_id"] for row in rows}), 1)

    def test_normalized_subject_fallback_groups_replies(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "maildir"
            root.mkdir()
            (root / "1").write_bytes(b"Message-ID: <one@example.org>\r\nSubject: Budget review\r\n\r\nfirst\r\n")
            (root / "2").write_bytes(b"Message-ID: <two@example.org>\r\nSubject: Re: Budget review\r\n\r\nreply\r\n")
            output = Path(temp_dir) / "processed"
            prepare_dataset(root, output)
            rows = [json.loads(line) for line in (output / "features.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["thread_group_id"], rows[1]["thread_group_id"])

    def test_summary_contains_aggregate_counts_only(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            features_path = Path(temp_dir) / "features.jsonl"
            output_path = Path(temp_dir) / "summary.json"
            features_path.write_text(json.dumps({
                "content_sha256": "a" * 64, "thread_group_id": "b" * 64, "parse_status": "ok",
                "headers": {"present": ["from", "date"]},
                "authentication": {"authentication_results_header_count": 0, "received_spf_header_count": 0,
                                    "dkim_signature_header_count": 0, "claim_syntax_valid": None,
                                    "spf_claims": [], "dkim_claims": [], "dmarc_claims": [], "dkim_signature_syntax": []},
                "urls": [], "attachment_metadata": [], "safe_indicators": [],
            }) + "\n", encoding="utf-8")
            summary = summarize_features(features_path, output_path)
            self.assertEqual(summary["unique_messages"], 1)
            self.assertEqual(summary["header_presence_counts"], {"date": 1, "from": 1})
            self.assertEqual(summary["split_groups"]["count"], 1)
            self.assertNotIn("content_sha256", summary)


if __name__ == "__main__":
    unittest.main()
