/* Email Risk Analyzer — Frontend Interactions */

function badgeHtml(classification) {
    if (classification === "HIGH RISK") {
        return `<span class="risk-badge risk-high"><i class="fa-solid fa-triangle-exclamation"></i> HIGH RISK</span>`;
    }
    if (classification === "SUSPICIOUS") {
        return `<span class="risk-badge risk-suspicious"><i class="fa-solid fa-circle-exclamation"></i> SUSPICIOUS</span>`;
    }
    return `<span class="risk-badge risk-safe"><i class="fa-solid fa-shield-check"></i> SAFE</span>`;
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
}

async function analyzeSampleCard(btn, source) {
    const targetId = btn.dataset.target;
    const out = document.getElementById(targetId);
    const originalText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-1"></i> Analyzing...`;

    const payload = {
        sender_email: btn.dataset.sender || "",
        subject: btn.dataset.subject || "",
        body: btn.dataset.body || "",
        attachment: btn.dataset.attachment || "",
        source: source || "sample",
        save_history: true,
    };

    try {
        const res = await fetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) {
            out.innerHTML = `<div class="alert alert-danger py-2 mt-2 mb-0">${escapeHtml(data.error || "Analysis failed")}</div>`;
            return;
        }

        const findingsList = (data.findings || []).length
            ? data.findings
                  .map(
                      (f) => `
                <li class="mb-1">
                    <strong>${escapeHtml(f.title)}</strong>
                    <span class="text-info mono">(+${f.points})</span>
                    <span class="text-secondary">— ${escapeHtml(f.detail)}</span>
                </li>`
                  )
                  .join("")
            : `<li class="text-secondary">No rule-based warning signs triggered. (Always verify unexpected emails independently.)</li>`;

        out.innerHTML = `
            <div class="mt-3 p-3 rounded fade-in" style="background: rgba(7, 13, 27, 0.72); border: 1px solid rgba(56, 189, 248, 0.22);">
                <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-2">
                    <div class="d-flex align-items-center gap-2">
                        ${badgeHtml(data.classification)}
                        <span class="fw-bold">Risk Score: ${data.score}/100</span>
                    </div>
                    <span class="text-muted small">eval label: <code class="text-info">${escapeHtml(data.eval_label)}</code></span>
                </div>
                <p class="small text-secondary mb-2">${escapeHtml(data.summary_explanation)}</p>
                <ul class="small mb-0 ps-3">${findingsList}</ul>
            </div>
        `;
    } catch (err) {
        out.innerHTML = `<div class="alert alert-danger py-2 mt-2 mb-0">Request error: ${escapeHtml(err.message)}</div>`;
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalText;
    }
}

async function analyzeAllSamples(source) {
    const buttons = document.querySelectorAll(".js-analyze-sample");
    const runAllBtn = document.getElementById("runAllBtn");
    if (runAllBtn) {
        runAllBtn.disabled = true;
        runAllBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-2"></i>Analyzing ${buttons.length} emails...`;
    }
    for (const btn of buttons) {
        await analyzeSampleCard(btn, source);
    }
    if (runAllBtn) {
        runAllBtn.disabled = false;
        runAllBtn.innerHTML = `<i class="fa-solid fa-check me-2"></i>All ${buttons.length} Analyzed`;
    }
}

document.addEventListener("DOMContentLoaded", () => {
    // Wire up individual sample analysis buttons
    document.querySelectorAll(".js-analyze-sample").forEach((btn) => {
        btn.addEventListener("click", () => analyzeSampleCard(btn, btn.dataset.source || "sample"));
    });

    // Live search filter for samples page
    const filterInput = document.getElementById("sampleSearch");
    if (filterInput) {
        filterInput.addEventListener("input", () => {
            const q = filterInput.value.trim().toLowerCase();
            document.querySelectorAll(".sample-item").forEach((card) => {
                const hay = (card.dataset.search || "").toLowerCase();
                card.style.display = hay.includes(q) ? "" : "none";
            });
        });
    }
});
