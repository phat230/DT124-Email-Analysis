"""Command-line interface for the DT124 workflow."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .dataset import DEFAULT_MAX_MESSAGE_BYTES, download_enron, prepare_dataset, regroup_from_archive
from .evaluation import DEFAULT_INNER_FOLDS, evaluate_labeled
from .summary import summarize_features


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dt124", description="Offline, safe EML metadata analysis")
    commands = parser.add_subparsers(dest="command", required=True)

    download = commands.add_parser("download", help="Download the May 2015 CMU Enron archive")
    download.add_argument("--output", type=Path, default=Path("data/raw/enron_mail_20150507.tar.gz"))
    download.add_argument("--download-url", default="https://www.cs.cmu.edu/~enron/enron_mail_20150507.tar.gz")

    prepare = commands.add_parser("prepare", help="Parse an archive or extracted maildir into sanitized features")
    prepare.add_argument("--input", type=Path, required=True)
    prepare.add_argument("--output", type=Path, default=Path("data/processed"))
    prepare.add_argument("--max-message-bytes", type=int, default=DEFAULT_MAX_MESSAGE_BYTES)
    prepare.add_argument("--max-messages", type=int, default=None, help="Optional bounded pilot run")

    summarize = commands.add_parser("summarize", help="Aggregate parser/field/URL/attachment/group counts")
    summarize.add_argument("--features", type=Path, default=Path("data/processed/features.jsonl"))
    summarize.add_argument("--output", type=Path, default=Path("data/processed/summary.json"))

    regroup = commands.add_parser("regroup", help="Rebuild conversation groups, including normalized-subject fallback")
    regroup.add_argument("--archive", type=Path, required=True)
    regroup.add_argument("--features", type=Path, default=Path("data/processed/features.jsonl"))
    regroup.add_argument("--max-message-bytes", type=int, default=DEFAULT_MAX_MESSAGE_BYTES)

    evaluate = commands.add_parser("evaluate", help="Run repeated grouped CV on a labeled subset")
    evaluate.add_argument("--features", type=Path, default=Path("data/processed/features.jsonl"))
    evaluate.add_argument("--labels", type=Path, required=True)
    evaluate.add_argument("--output", type=Path, default=Path("results/latest"))
    evaluate.add_argument("--folds", type=int, default=3)
    evaluate.add_argument("--inner-folds", type=int, default=DEFAULT_INNER_FOLDS)
    evaluate.add_argument("--seeds", type=int, nargs="+", default=[17, 41, 73])
    return parser


def main() -> None:
    args = _build_parser().parse_args()
    if args.command == "download":
        print(json.dumps(download_enron(args.output, args.download_url), indent=2))
    elif args.command == "prepare":
        if args.max_message_bytes <= 0 or (args.max_messages is not None and args.max_messages <= 0):
            raise SystemExit("max-message-bytes and max-messages must be positive")
        result = prepare_dataset(args.input, args.output, args.max_message_bytes, args.max_messages)
        print(json.dumps(result, indent=2))
    elif args.command == "summarize":
        print(json.dumps(summarize_features(args.features, args.output), indent=2))
    elif args.command == "regroup":
        print(json.dumps(regroup_from_archive(args.archive, args.features, args.max_message_bytes), indent=2))
    elif args.command == "evaluate":
        result = evaluate_labeled(args.features, args.labels, args.output, tuple(args.seeds), args.folds, args.inner_folds)
        print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
