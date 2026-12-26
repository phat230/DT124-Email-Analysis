"""Tạo bộ EML mô phỏng và chạy CLI DT124 trên máy cục bộ."""

from email.message import EmailMessage
from email.policy import SMTP
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys


DEMO = Path(__file__).resolve().parent
ROOT = DEMO.parents[1]
INPUT = DEMO / "inputs"
OUTPUT = DEMO / "output"


def make_message(suspicious):
    message = EmailMessage(policy=SMTP)
    message["From"] = "lab@accounts.example"
    message["To"] = "student@classroom.example"
    message["Date"] = "Sun, 06 Dec 2026 10:00:00 +0700"
    if suspicious:
        message["Subject"] = "Thu minh hoa metadata"
        message["Message-ID"] = "<flagged@dt124.example>"
        message["Reply-To"] = "contact@reply.example"
        message["Authentication-Results"] = "mx.classroom.example; spf=softfail; dkim=fail"
        message.set_content("Synthetic metadata test. Reference: http://192.0.2.20:8080/minh-hoa")
        message.add_attachment("Inert attachment for metadata only.\n", filename="ghi-chu.txt")
        message.set_boundary("dt124_demo_mime_boundary")
    else:
        message["Subject"] = "Thong bao thuc hanh"
        message["Message-ID"] = "<plain@dt124.example>"
        message["Reply-To"] = "lab@accounts.example"
        message.set_content("Synthetic control message. Notes: https://notes.example/tai-lieu")
    return message.as_bytes()


def run_cli(*args):
    args = [str(a.relative_to(ROOT)) if isinstance(a, Path) else a for a in args]
    command = [sys.executable, "-m", "dt124", *args]
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, "PYTHONPATH": "src"},
                            check=True, capture_output=True, encoding="utf-8")
    return f"> python -m dt124 {' '.join(args)}\n{result.stdout}"


def main():
    INPUT.mkdir(parents=True, exist_ok=True)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    plain = make_message(suspicious=False)
    (INPUT / "01_thu_thuong.eml").write_bytes(plain)
    (INPUT / "02_thu_minh_hoa.eml").write_bytes(make_message(suspicious=True))
    (INPUT / "03_ban_sao.eml").write_bytes(plain)
    provenance = {
        "dataset": "DT124 synthetic EML demo",
        "version": "1",
        "source_path": INPUT.name,
        "source": "Generated locally by report/demo/chay_demo.py",
        "archive_sha256": None,
        "input_sha256": {path.name: sha256(path.read_bytes()).hexdigest()
                         for path in sorted(INPUT.glob("*.eml"))},
    }
    (DEMO / "dataset_manifest.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    prepare = run_cli("prepare", "--input", INPUT, "--output", OUTPUT)
    summary = run_cli("summarize", "--features", OUTPUT / "features.jsonl", "--output", OUTPUT / "summary.json")
    (DEMO / "nhat_ky_cli.txt").write_text(prepare + "\n" + summary, encoding="utf-8")

    manifest = json.loads((OUTPUT / "manifest.json").read_text(encoding="utf-8"))
    records = [json.loads(line) for line in (OUTPUT / "features.jsonl").read_text(encoding="utf-8").splitlines()]
    flagged = next(record for record in records if record["safe_indicators"])
    control = next(record for record in records if not record["safe_indicators"])
    print(json.dumps({"counts": manifest["counts"], "coverage": manifest["coverage"],
                      "flagged": flagged, "control": control}, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
