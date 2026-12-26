import csv
import json
import tempfile
import unittest
from pathlib import Path

from dt124.evaluation import _metrics, _select_f1_threshold, evaluate_labeled
from dt124.model import LogisticRegression, grouped_stratified_folds


class ModelAndEvaluationTests(unittest.TestCase):
    def test_grouped_folds_keep_groups_intact_and_both_classes_present(self):
        labels = [0, 0, 0, 1, 1, 1]
        groups = ["n1", "n2", "n3", "p1", "p2", "p3"]
        folds = grouped_stratified_folds(labels, groups, n_splits=3, seed=17)
        seen = {}
        for fold_index, indexes in enumerate(folds):
            self.assertEqual({labels[i] for i in indexes}, {0, 1})
            for index in indexes:
                self.assertNotIn(groups[index], seen)
                seen[groups[index]] = fold_index
        self.assertEqual(len(seen), 6)

    def test_evaluation_writes_metrics_config_log_and_error_analysis(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            feature_path = root / "features.jsonl"
            label_path = root / "labels.csv"
            output = root / "results"
            records = []
            with label_path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(["content_sha256", "label"])
                for index, label in enumerate([0, 0, 0, 1, 1, 1]):
                    digest = f"{index:064x}"
                    record = {
                        "content_sha256": digest,
                        "thread_group_id": f"group-{index}",
                        "urls": [
                            {"host": f"host{index}-{url_index}.example", "scheme": "http", "host_is_ip": False,
                             "host_has_punycode": False, "nonstandard_port": False}
                            for url_index in range(1 + index % 2)
                        ],
                        "authentication": {"spf_claims": ["fail"] if label else [], "dkim_claims": [], "authentication_results_header_count": 0, "received_spf_header_count": 1 if label else 0},
                        "headers": {"reply_to_domains": ["other.example"] if label else [], "from_domains": ["sender.example"], "received_hop_count": index},
                        "attachment_metadata": [{"extension": ".exe", "double_extension": False}] if label else [],
                        "safe_indicators": ["claimed_spf_failure", "risky_attachment_extension"] if label else [],
                    }
                    records.append(record)
                    writer.writerow([digest, label])
            feature_path.write_text("\n".join(json.dumps(row) for row in records) + "\n", encoding="utf-8")
            result = evaluate_labeled(feature_path, label_path, output, seeds=(17, 41, 73), n_splits=3)
            self.assertEqual(len(result["folds"]["variant"]), 9)
            self.assertEqual(len(result["folds"]["without_urls"]), 9)
            self.assertTrue((output / "metrics.json").exists())
            self.assertTrue((output / "config.json").exists())
            self.assertTrue((output / "run.log").exists())
            self.assertTrue((output / "error_analysis.csv").exists())
            self.assertTrue((output / "fold_assignments.csv").exists())
            self.assertTrue((output / "predictions.csv").exists())
            self.assertTrue((output / "coefficients.csv").exists())
            self.assertEqual(result["summary"]["variant"]["f1_phishing"]["fold_count"], 9)
            self.assertIn("average_precision", result["summary"]["variant"])
            self.assertIn("roc_auc", result["summary"]["variant"])
            self.assertEqual(result["protocol"], "nested repeated group-stratified cross-validation")
            self.assertEqual(len(result["folds"]["previous_variant"]), 9)
            self.assertEqual(len(result["folds"]["variant_fixed_threshold"]), 9)
            self.assertEqual(len(result["folds"]["variant"]), 9)
            self.assertEqual(result["paired_differences"]["v2_tuned_minus_previous"]["upper_minus_lower"]["f1_phishing"]["paired_fold_count"], 9)
            with (output / "fold_assignments.csv").open(encoding="utf-8") as stream:
                assignments = list(csv.DictReader(stream))
            for seed in {row["seed"] for row in assignments}:
                group_to_fold = {}
                for row in (assignment for assignment in assignments if assignment["seed"] == seed):
                    group = row["group_id_sha256"]
                    self.assertTrue(group not in group_to_fold or group_to_fold[group] == row["fold"])
                    group_to_fold[group] = row["fold"]
            config = json.loads((output / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(config["outer_folds"], 3)
            self.assertEqual(config["inner_folds"], 2)
            self.assertEqual(len(config["features_sha256"]), 64)

    def test_logistic_regression_converges_on_separable_data(self):
        rows = [[-3.0, -2.0], [-2.0, -1.0], [-1.0, -2.0], [1.0, 2.0], [2.0, 1.0], [3.0, 2.0]]
        labels = [0, 0, 0, 1, 1, 1]
        model = LogisticRegression(l2=0.1).fit(rows, labels)
        probabilities = model.predict_proba(rows)
        self.assertTrue(model.converged)
        self.assertLess(probabilities[0], 0.2)
        self.assertGreater(probabilities[-1], 0.8)
        self.assertEqual(model.predict(rows), labels)

    def test_probability_metrics_and_inner_threshold_selection(self):
        labels = [0, 0, 1, 1]
        scores = [0.1, 0.4, 0.35, 0.8]
        predictions = [int(value >= 0.5) for value in scores]
        result = _metrics(labels, predictions, scores)
        self.assertAlmostEqual(result["average_precision"], 5 / 6)
        self.assertAlmostEqual(result["roc_auc"], 0.75)
        threshold, inner_f1 = _select_f1_threshold(labels, scores)
        self.assertIn(threshold, scores + [0.5])
        self.assertGreaterEqual(inner_f1, result["f1_phishing"])

    def test_grouped_folds_reject_impossible_class_split(self):
        with self.assertRaisesRegex(ValueError, "distinct groups"):
            grouped_stratified_folds([0, 0, 0, 1], ["n1", "n2", "n3", "p1"], 3, 17)

    def test_grouped_folds_balance_many_imbalanced_pure_groups(self):
        groups = [f"group-{group}" for group in range(60) for _ in range(3)]
        labels = [int(group < 12) for group in range(60) for _ in range(3)]
        for seed in (17, 41, 73):
            folds = grouped_stratified_folds(labels, groups, n_splits=3, seed=seed)
            self.assertEqual(sorted(index for fold in folds for index in fold), list(range(180)))
            groups_by_fold = [{groups[index] for index in fold} for fold in folds]
            self.assertEqual(sum(len(names) for names in groups_by_fold), 60)
            for fold in folds:
                self.assertEqual(len(fold), 60)
                self.assertEqual(sum(labels[index] for index in fold), 12)


if __name__ == "__main__":
    unittest.main()
