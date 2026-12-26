"""Fit the two DT124 demo models and build data for the offline web presentation."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import statistics
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dt124 import features, model
from run_final_experiments import FIXTURE_SEED, SEEDS, make_fixture

DEFAULT_EXPERIMENT = ROOT / "results" / "final-benchmark-v2-2026-12-06"
DEFAULT_ENRON = ROOT / "data" / "processed"
DEFAULT_OUTPUT = ROOT / "web" / "data"
SAMPLE_DIR = ROOT / "report" / "demo" / "inputs"
THRESHOLD = 0.5

SAMPLES = (
    (
        "normal", "Thư thông thường",
        "Một URL HTTPS và From trùng miền Reply-To.",
        "01_thu_thuong.eml",
    ),
    (
        "review", "Thư cần xem lại",
        "Reply-To khác miền, SPF/DKIM khai báo lỗi, URL dùng IP và có tệp .txt.",
        "02_thu_minh_hoa.eml",
    ),
    (
        "duplicate", "Bản sao của thư thường",
        "Giống từng byte với thư thường. Có thể kiểm tra bằng SHA-256.",
        "03_ban_sao.eml",
    ),
)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fit_models(feature_path: Path, labels_path: Path, experiment_dir: Path) -> tuple[dict, dict]:
    fixture_sha256 = {path.name: file_sha256(path) for path in (feature_path, labels_path)}
    with labels_path.open(encoding="utf-8", newline="") as stream:
        labels_by_id = {row["content_sha256"]: int(row["label"]) for row in csv.DictReader(stream)}
    with feature_path.open(encoding="utf-8") as stream:
        records = sorted(
            (json.loads(line) for line in stream if line.strip()),
            key=lambda row: row["content_sha256"],
        )
    labels = [labels_by_id[row["content_sha256"]] for row in records]
    groups = {row["thread_group_id"] for row in records}
    stats = {
        "training_messages": len(records),
        "groups": len(groups),
        "positive": sum(labels),
        "negative": len(labels) - sum(labels),
        "v1_features": len(features.LEGACY_FEATURE_NAMES),
        "v2_features": len(features.FEATURE_NAMES),
    }
    if (len(labels_by_id), len(records), len(groups), set(labels)) != (900, 900, 300, {0, 1}):
        raise ValueError("Unexpected synthetic fixture size, group count, or classes.")

    model_parameters = {}
    settings = (
        (
            "v1", model.LegacyLogisticRegression, features.LEGACY_FEATURE_NAMES,
            features.feature_vector_v1, {"l2": 0.5, "learning_rate": 0.2, "max_iter": 400},
        ),
        ("v2", model.LogisticRegression, features.FEATURE_NAMES, features.feature_vector, {"l2": 0.1, "max_iter": 200}),
    )
    for key, classifier, names, vector, hyperparameters in settings:
        fitted = classifier(**hyperparameters).fit([vector(row) for row in records], labels)
        model_parameters[key] = {
            "feature_names": list(names),
            "means": fitted.means,
            "scales": fitted.scales,
            "weights": fitted.weights,
            "intercept": fitted.intercept,
            "hyperparameters": hyperparameters,
            "iterations": fitted.n_iter,
            "converged": fitted.converged,
        }

    recorded = {name: file_sha256(experiment_dir / name) for name in fixture_sha256}
    artifact = {
        "schema_version": 1,
        "threshold": THRESHOLD,
        "training": {
            **stats,
            "source": "scripts/run_final_experiments.py::make_fixture",
            "scope": "full fit on generated fixture for inference demonstration; CV performance comes from separate saved runs",
            "seed": FIXTURE_SEED,
            "fixture_sha256": fixture_sha256,
            "recorded_cv_input_identical": fixture_sha256 == recorded,
            "python_version": platform.python_version(),
            "code_sha256": {
                "src/dt124/features.py": file_sha256(Path(features.__file__)),
                "src/dt124/model.py": file_sha256(Path(model.__file__)),
                "scripts/run_final_experiments.py": file_sha256(ROOT / "scripts" / "run_final_experiments.py"),
            },
        },
        "models": model_parameters,
    }
    return artifact, stats


def read_overview(experiment_dir: Path, enron_dir: Path, stats: dict, samples: list[dict]) -> dict:
    summary_file = experiment_dir / "experiment_summary.json"
    metrics_file = experiment_dir / "synthetic_cv_by_seed.csv"
    manifest_file = enron_dir / "manifest.json"
    enron_summary_file = enron_dir / "summary.json"
    experiment = read_json(summary_file)
    source = read_json(manifest_file)
    enron_summary = read_json(enron_summary_file)
    if source["output_sha256"] != enron_summary["features_sha256"]:
        raise ValueError("Enron manifest and aggregate summary refer to different feature artifacts.")
    counts = source["counts"]

    with metrics_file.open(encoding="utf-8", newline="") as stream:
        metrics = {(int(row["seed"]), row["model"]): row for row in csv.DictReader(stream)}
    results = []
    for seed in SEEDS:
        v1 = metrics[seed, "previous_variant"]
        v2 = metrics[seed, "variant_fixed_threshold"]
        tuned = metrics[seed, "variant"]
        results.append({
            "seed": seed, "v1_f1": float(v1["f1_synthetic_positive"]),
            "v2_f1": float(v2["f1_synthetic_positive"]), "v2_tuned_f1": float(tuned["f1_synthetic_positive"]),
            "v1_ap": float(v1["average_precision"]), "v2_ap": float(v2["average_precision"]),
            "v1_fp": int(v1["fp"]), "v2_fp": int(v2["fp"]),
            "v1_fn": int(v1["fn"]), "v2_fn": int(v2["fn"]),
        })

    controlled = experiment["controlled_solver"]
    pairs = [
        {
            "seed": row["seed"], "v1_seconds": row["models"]["gradient_descent"]["fit_wall_seconds"],
            "v2_seconds": row["models"]["lbfgs"]["fit_wall_seconds"],
            "speedup": row["speed_ratio_gd_over_lbfgs"],
        }
        for row in controlled["pairs"]
    ]
    history = []
    for index in range(1, 4):
        historical_file = experiment_dir.parent / f"solver-comparison-run-{index:02}.json"
        if historical_file.is_file():
            row = read_json(historical_file)
            v1_s = row["models"]["previous_gradient_descent"]["fit_wall_seconds"]
            v2_s = row["models"]["upgraded_lbfgs"]["fit_wall_seconds"]
            history.append({
                "run": index, "seed": row["seed"], "v1_seconds": v1_s, "v2_seconds": v2_s,
                "speedup": v1_s / v2_s, "source_sha256": file_sha256(historical_file),
            })
    return {
        "dataset": {
            "messages": counts["candidates"], "parsed": counts["parsed"],
            "coverage": source["coverage"]["parse_coverage"], "url_messages": counts["with_urls"],
            "groups": enron_summary["split_groups"]["count"],
            "auth_headers": counts["with_authentication_headers"], "attachments": counts["with_attachment_metadata"],
            "version": source["version"], "archive_sha256": source["archive_sha256"],
            "processing_seconds": source["elapsed_wall_seconds"],
        },
        "results": results,
        "optimizer": {
            "pairs": pairs, "mean_speedup": controlled["fit_ratio"]["mean"],
            "mean_v1_seconds": statistics.mean(row["v1_seconds"] for row in pairs),
            "mean_v2_seconds": statistics.mean(row["v2_seconds"] for row in pairs),
        },
        "historical_optimizer": {
            "pairs": history,
            "scope": "archived computational benchmark with distinct original objectives",
        },
        "bootstrap": experiment["synthetic_cv"]["paired_group_bootstrap"],
        "models": stats,
        "samples": samples,
        "provenance_sha256": {
            "enron_manifest": file_sha256(manifest_file), "enron_summary": file_sha256(enron_summary_file),
            "experiment_summary": file_sha256(summary_file), "synthetic_cv_by_seed": file_sha256(metrics_file),
        },
    }


def export_demo_zip(path: Path, input_files: tuple[Path, Path], sample_files: dict, training: dict, samples: list[dict]) -> None:
    readme = """DT124 — Dữ liệu cho demo cục bộ

examples/ có ba tệp EML được tạo cho báo cáo. Có thể tải từng tệp lên web demo
để xem thông tin thư và hai điểm mô hình. duplicate.eml giống từng byte với
normal.eml. Các địa chỉ trong mẫu dành cho minh họa. Phần tệp đính kèm là văn
bản trơ và demo chỉ đọc metadata.

training/ có 900 bản ghi đặc trưng mô phỏng trong 300 nhóm và nhãn tương ứng
được ghép qua cột content_sha256. Nhãn 0 và 1 biểu thị hai lớp của bộ sinh.
Đây là bộ dữ liệu phục vụ so sánh phương pháp trên tình huống mô phỏng.

manifest.json ghi SHA-256 và nguồn của từng nhóm dữ liệu. Gói này chỉ chứa
các mẫu tổng hợp và đặc trưng của bộ sinh. File model của web được tạo lại
từ dự án bằng lệnh python scripts/prepare_web_data.py.

Để đánh giá trên bộ mô phỏng sau khi giải nén, từ thư mục dự án DT124 chạy:
  PowerShell: $env:PYTHONPATH = "src"
  python -m dt124 evaluate --features <thu_muc_giai_nen>/training/synthetic_features.jsonl --labels <thu_muc_giai_nen>/training/synthetic_labels.csv --output results/from-demo-data
"""
    manifest = {
        "schema_version": 1,
        "training": training,
        "examples": [{"file": f"examples/{sample['id']}.eml", **sample} for sample in samples],
    }
    files = {
        "README.txt": readme.encode("utf-8"),
        "manifest.json": (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        **{f"examples/{name}.eml": payload for name, payload in sample_files.items()},
        **{f"training/{file.name}": file.read_bytes() for file in input_files},
    }
    with ZipFile(path, "w") as archive:
        for name, payload in files.items():
            entry = ZipInfo(name)
            entry.compress_type = ZIP_DEFLATED
            archive.writestr(entry, payload)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", type=Path, default=DEFAULT_EXPERIMENT, help="Saved DT124 experiment directory")
    parser.add_argument("--enron", type=Path, default=DEFAULT_ENRON, help="Saved Enron aggregate manifests directory")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Destination for web demo artifacts")
    args = parser.parse_args()

    sample_files = {sample_id: (SAMPLE_DIR / filename).read_bytes() for sample_id, _, _, filename in SAMPLES}
    if sample_files["normal"] != sample_files["duplicate"]:
        raise ValueError("The duplicate example must be byte-identical to the normal example.")
    samples = [
        {"id": sample_id, "name": title, "description": description,
         "sha256": hashlib.sha256(sample_files[sample_id]).hexdigest()}
        for sample_id, title, description, _ in SAMPLES
    ]
    with tempfile.TemporaryDirectory(prefix="dt124-web-fixture-") as stage:
        fixture_paths = make_fixture(Path(stage))
        artifact, stats = fit_models(*fixture_paths, args.experiment)
        overview = read_overview(args.experiment, args.enron, stats, samples)
        args.output.mkdir(parents=True, exist_ok=True)
        sample_output = args.output / "samples"
        sample_output.mkdir(exist_ok=True)
        for sample_id, payload in sample_files.items():
            (sample_output / f"{sample_id}.eml").write_bytes(payload)
        write_json(args.output / "models.json", artifact)
        write_json(args.output / "overview.json", overview)
        export_demo_zip(args.output / "demo-data.zip", fixture_paths, sample_files, artifact["training"], samples)
    print(f"Saved DT124 demo artifacts to {args.output.resolve()}")


if __name__ == "__main__":
    main()
