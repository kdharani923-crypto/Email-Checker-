"""Flask web application for the Email Risk Analyzer cybersecurity dashboard."""
from datetime import datetime
import json
import sqlite3

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from analyzer import analyze_email, load_brands_and_shorteners
from config import (
    DB_PATH,
    INSTANCE_DIR,
    PRACTICE_CSV,
    RISK_THRESHOLDS,
    RULE_WEIGHTS,
    SECRET_KEY,
    SUBMISSION_CSV,
)
from evaluation.evaluator import evaluate_dataset, load_emails_csv

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY


# ---------------------------------------------------------------------------
# Database Helpers (stores metadata only — never full raw email bodies)
# ---------------------------------------------------------------------------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_email TEXT,
                sender_domain TEXT,
                subject TEXT,
                score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                eval_label TEXT NOT NULL,
                findings_count INTEGER NOT NULL,
                findings_json TEXT,
                source TEXT DEFAULT 'manual',
                analyzed_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_analysis(result: dict, source: str = "manual"):
    meta = result.get("email_meta", {})
    summary_findings = [
        {"title": f["title"], "severity": f["severity"], "points": f["points"], "detail": f["detail"]}
        for f in result.get("findings", [])
    ]
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO analysis_history (
                sender_email, sender_domain, subject, score,
                classification, eval_label, findings_count, findings_json,
                source, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (meta.get("sender_email") or "")[:200],
                (meta.get("sender_domain") or "")[:120],
                (meta.get("subject") or "(No Subject)")[:200],
                result["score"],
                result["classification"],
                result["eval_label"],
                len(result.get("findings", [])),
                json.dumps(summary_findings),
                source,
                now,
            ),
        )
        conn.commit()


def get_dashboard_stats() -> dict:
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM analysis_history").fetchone()[0]
        safe = conn.execute(
            "SELECT COUNT(*) FROM analysis_history WHERE classification = 'SAFE'"
        ).fetchone()[0]
        suspicious = conn.execute(
            "SELECT COUNT(*) FROM analysis_history WHERE classification = 'SUSPICIOUS'"
        ).fetchone()[0]
        high_risk = conn.execute(
            "SELECT COUNT(*) FROM analysis_history WHERE classification = 'HIGH RISK'"
        ).fetchone()[0]
        recent = conn.execute(
            "SELECT * FROM analysis_history ORDER BY id DESC LIMIT 6"
        ).fetchall()
    return {
        "total": total,
        "safe": safe,
        "suspicious": suspicious,
        "high_risk": high_risk,
        "recent": recent,
    }


init_db()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    stats = get_dashboard_stats()
    brands_data = load_brands_and_shorteners()
    return render_template(
        "index.html",
        stats=stats,
        brand_count=len(brands_data["brands"]),
        shortener_count=len(brands_data["shorteners"]),
        thresholds=RISK_THRESHOLDS,
    )


@app.route("/analyzer", methods=["GET", "POST"])
def analyzer_page():
    result = None
    form_data = {
        "sender_email": "",
        "sender_name": "",
        "subject": "",
        "body": "",
        "attachment": "",
        "raw_email": "",
    }
    if request.method == "POST":
        for key in form_data:
            form_data[key] = request.form.get(key, "")

        if not any(v.strip() for v in form_data.values()):
            flash("Please enter at least one email field or paste raw email content to analyze.", "warning")
        else:
            result = analyze_email(
                sender_email=form_data["sender_email"],
                sender_name=form_data["sender_name"],
                subject=form_data["subject"],
                body=form_data["body"],
                attachment=form_data["attachment"],
                raw_email=form_data["raw_email"],
            )
            save_analysis(result, source="manual")

    return render_template("analyzer.html", result=result, form_data=form_data)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON input."}), 400

    sender_email = str(payload.get("sender_email", ""))
    sender_name = str(payload.get("sender_name", ""))
    subject = str(payload.get("subject", ""))
    body = str(payload.get("body", ""))
    attachment = str(payload.get("attachment", ""))
    raw_email = str(payload.get("raw_email", ""))
    source = str(payload.get("source", "api"))[:32]

    if not any(v.strip() for v in (sender_email, sender_name, subject, body, attachment, raw_email)):
        return jsonify({"error": "Empty email input. Please provide email content."}), 400

    result = analyze_email(
        sender_email=sender_email,
        sender_name=sender_name,
        subject=subject,
        body=body,
        attachment=attachment,
        raw_email=raw_email,
    )
    if payload.get("save_history", True):
        save_analysis(result, source=source)

    return jsonify(result)


@app.route("/samples")
def samples_page():
    raw_rows = load_emails_csv(PRACTICE_CSV)
    # Strip expected labels and reasons so ordinary users are NOT shown answers before analysis
    public_samples = [
        {
            "id": r.get("id", ""),
            "sender": r.get("sender", ""),
            "subject": r.get("subject", ""),
            "body": r.get("body", ""),
            "attachment": r.get("attachment", ""),
        }
        for r in raw_rows
    ]
    return render_template("samples.html", samples=public_samples)


@app.route("/submission")
def submission_page():
    rows = load_emails_csv(SUBMISSION_CSV)
    safe_count = sum(1 for r in rows if r.get("expected", "").strip().lower() == "safe")
    suspicious_count = sum(1 for r in rows if r.get("expected", "").strip().lower() == "suspicious")
    return render_template(
        "submission.html",
        emails=rows,
        safe_count=safe_count,
        suspicious_count=suspicious_count,
    )


@app.route("/evaluation")
def evaluation_page():
    dataset = request.args.get("dataset", "practice")
    if dataset not in ("practice", "submission"):
        dataset = "practice"
    run = request.args.get("run", "1")
    eval_result = evaluate_dataset(dataset) if run == "1" else None
    return render_template(
        "evaluation.html",
        dataset=dataset,
        eval_result=eval_result,
        thresholds=RISK_THRESHOLDS,
        weights=RULE_WEIGHTS,
    )


@app.route("/evaluation/export/<dataset>")
def export_evaluation_csv(dataset):
    if dataset not in ("practice", "submission"):
        flash("Invalid dataset specified.", "danger")
        return redirect(url_for("evaluation_page"))

    # Always generate fresh CSV from real analysis
    evaluate_dataset(dataset)
    csv_path = INSTANCE_DIR / f"results_{dataset}.csv"
    if not csv_path.exists():
        flash("Could not generate results CSV.", "danger")
        return redirect(url_for("evaluation_page", dataset=dataset))

    return send_file(
        csv_path,
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"email_risk_results_{dataset}.csv",
    )


@app.route("/awareness")
def awareness_page():
    brands_data = load_brands_and_shorteners()
    return render_template(
        "awareness.html",
        brands=brands_data["brands"],
        shorteners=sorted(brands_data["shorteners"]),
    )


@app.route("/history")
def history_page():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM analysis_history ORDER BY id DESC").fetchall()
    history_items = []
    for row in rows:
        item = dict(row)
        try:
            item["findings"] = json.loads(item["findings_json"] or "[]")
        except Exception:
            item["findings"] = []
        history_items.append(item)
    return render_template("history.html", history_items=history_items)


@app.route("/history/delete/<int:item_id>", methods=["POST"])
def delete_history_item(item_id):
    with get_db() as conn:
        conn.execute("DELETE FROM analysis_history WHERE id = ?", (item_id,))
        conn.commit()
    flash("History entry deleted.", "info")
    return redirect(url_for("history_page"))


@app.route("/history/clear", methods=["POST"])
def clear_history():
    with get_db() as conn:
        conn.execute("DELETE FROM analysis_history")
        conn.commit()
    flash("All analysis history cleared.", "info")
    return redirect(url_for("history_page"))


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
