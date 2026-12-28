"""Integration wrapper that runs the original evaluate.py helper and computes real metrics."""
import csv
from pathlib import Path
import subprocess
import sys

from analyzer import analyze_email
from config import EVAL_DIR, INSTANCE_DIR, PRACTICE_CSV, SUBMISSION_CSV


def load_emails_csv(csv_path: Path) -> list[dict]:
    """Load fictional emails from a CSV file."""
    if not Path(csv_path).exists():
        return []
    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def get_dataset_path(dataset: str) -> Path:
    if dataset == "submission":
        return SUBMISSION_CSV
    return PRACTICE_CSV


def evaluate_dataset(dataset: str = "practice") -> dict:
    """Run the analyzer on all rows in the chosen dataset and evaluate results."""
    csv_path = get_dataset_path(dataset)
    rows = load_emails_csv(csv_path)
    if not rows:
        return {"error": f"Dataset not found or empty: {csv_path.name}"}

    predictions = []
    # Matrix matching evaluate.py: (expected, Low/Medium/High)
    matrix_3col = {
        "safe": {"Low": 0, "Medium": 0, "High": 0},
        "suspicious": {"Low": 0, "Medium": 0, "High": 0},
    }

    # Binary metrics: Low -> predicted safe (negative), Medium/High -> predicted suspicious (positive)
    tp = tn = fp = fn = 0
    false_positives = []
    false_negatives = []
    strict_false_alarms = []  # safe but High (evaluate.py exact definition)

    for row in rows:
        result = analyze_email(
            sender_email=row.get("sender", ""),
            subject=row.get("subject", ""),
            body=row.get("body", ""),
            attachment=row.get("attachment", ""),
        )
        expected = row.get("expected", "").strip().lower()
        eval_label = result["eval_label"]  # Low, Medium, High
        pred_binary = "suspicious" if eval_label in ("Medium", "High") else "safe"

        if expected in matrix_3col:
            matrix_3col[expected][eval_label] += 1

        if expected == "suspicious" and pred_binary == "suspicious":
            tp += 1
        elif expected == "safe" and pred_binary == "safe":
            tn += 1
        elif expected == "safe" and pred_binary == "suspicious":
            fp += 1
            false_positives.append({
                "id": row["id"],
                "subject": row["subject"],
                "score": result["score"],
                "label": result["classification"],
                "eval_label": eval_label,
                "why": row.get("why", ""),
            })
        elif expected == "suspicious" and pred_binary == "safe":
            fn += 1
            false_negatives.append({
                "id": row["id"],
                "subject": row["subject"],
                "score": result["score"],
                "label": result["classification"],
                "eval_label": eval_label,
                "why": row.get("why", ""),
            })

        if expected == "safe" and eval_label == "High":
            strict_false_alarms.append({
                "id": row["id"],
                "subject": row["subject"],
                "score": result["score"],
            })

        predictions.append({
            "id": row["id"],
            "sender": row.get("sender", ""),
            "subject": row.get("subject", ""),
            "expected": expected,
            "why": row.get("why", ""),
            "score": result["score"],
            "classification": result["classification"],
            "eval_label": eval_label,
            "pred_binary": pred_binary,
            "correct": (expected == pred_binary),
            "findings": result["findings"],
        })

    # Write id,label CSV required by original evaluate.py
    output_csv = INSTANCE_DIR / f"results_{dataset}.csv"
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "label"])
        for p in predictions:
            writer.writerow([p["id"], p["eval_label"]])

    # Run the original unmodified evaluate.py helper for the practice dataset
    evaluate_py_output = ""
    if dataset == "practice":
        proc = subprocess.run(
            [sys.executable, "evaluate.py", str(output_csv)],
            cwd=str(EVAL_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        evaluate_py_output = (proc.stdout or proc.stderr).strip()
    else:
        # Format an identical table for the 10 submission emails
        lines = [
            f"{'':12}{'Low':>6}{'Medium':>8}{'High':>6}",
            f"{'safe':12}{matrix_3col['safe']['Low']:>6}{matrix_3col['safe']['Medium']:>8}{matrix_3col['safe']['High']:>6}",
            f"{'suspicious':12}{matrix_3col['suspicious']['Low']:>6}{matrix_3col['suspicious']['Medium']:>8}{matrix_3col['suspicious']['High']:>6}",
            "",
            "False alarms (safe but High):",
        ]
        for fa in strict_false_alarms:
            lines.append(f"  #{fa['id']}: {fa['subject']}")
        lines.append("Misses (suspicious but Low):")
        for fn_item in false_negatives:
            lines.append(f"  #{fn_item['id']}: {fn_item['subject']}")
        evaluate_py_output = "\n".join(lines)

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "dataset": dataset,
        "dataset_name": "Practice Emails (30)" if dataset == "practice" else "Submission Emails (10)",
        "csv_filename": output_csv.name,
        "total": total,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": round(accuracy * 100, 1),
        "precision": round(precision * 100, 1),
        "recall": round(recall * 100, 1),
        "f1": round(f1 * 100, 1),
        "matrix_3col": matrix_3col,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "strict_false_alarms": strict_false_alarms,
        "evaluate_py_output": evaluate_py_output,
        "predictions": predictions,
    }
