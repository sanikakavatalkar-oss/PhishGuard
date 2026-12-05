let latestResult = null;
document.addEventListener("DOMContentLoaded", () => {

    const scanForm = document.getElementById("scanForm");
    const urlInput = document.getElementById("urlInput");
    const scanButton = document.getElementById("scanButton");

    const loadingState = document.getElementById("loadingState");
    const errorMessage = document.getElementById("errorMessage");
    const resultSection = document.getElementById("resultSection");

    // Date display
    document.getElementById("currentDate").textContent =
        new Date().toLocaleDateString("en-IN", {
            day: "numeric",
            month: "long",
            year: "numeric"
        });

    // Initialize icons
    function refreshIcons() {
        if (window.lucide) {
            window.lucide.createIcons();
        }
    }

    refreshIcons();


    // SAFE TEXT HELPER
    function createElement(tag, className, text) {
        const element = document.createElement(tag);

        if (className) {
            element.className = className;
        }

        element.textContent = text;

        return element;
    }


    // LOAD STATISTICS
  
async function loadStatistics() {

    try {

        const response = await fetch("/api/stats");

        if (!response.ok) {
            throw new Error("Could not load statistics.");
        }

        const data = await response.json();

        if (!data.success) return;

        const stats = data.statistics;

        document.getElementById("totalScans").textContent =
            stats.total_scans;

        document.getElementById("highRisk").textContent =
            stats.high_risk;

        document.getElementById("mediumRisk").textContent =
            stats.medium_risk;

        document.getElementById("lowRisk").textContent =
            stats.low_risk;

        // Update analytics
        updateAnalytics(stats);

    } catch (error) {
        console.error("Statistics error:", error);
    }
}


// THREAT DISTRIBUTION ANALYTICS
function updateAnalytics(stats) {

    const total = stats.total_scans;

    const categories = [
        {
            count: stats.high_risk,
            bar: "highBar",
            percent: "highPercent"
        },
        {
            count: stats.medium_risk,
            bar: "mediumBar",
            percent: "mediumPercent"
        },
        {
            count: stats.low_risk,
            bar: "lowBar",
            percent: "lowPercent"
        }
    ];

    categories.forEach(category => {

        const percentage = total > 0
            ? (category.count / total) * 100
            : 0;

        document.getElementById(category.bar).style.width =
            percentage + "%";

        document.getElementById(category.percent).textContent =
            percentage.toFixed(1) + "%";

    });

    document.getElementById("analyticsTotal").textContent = total;

    const summary = document.getElementById("threatSummary");
    const description = document.getElementById("threatDescription");

    if (total === 0) {

        summary.textContent = "No scans available";

        description.textContent =
            "Analyze URLs to generate security insights.";

    } else if (stats.high_risk > 0) {

        summary.textContent = "High-risk URLs detected";

        description.textContent =
            "Some analyzed URLs contain multiple suspicious indicators. Review them carefully.";

    } else if (stats.medium_risk > 0) {

        summary.textContent = "Suspicious indicators found";

        description.textContent =
            "Some URLs require further investigation based on their detected characteristics.";

    } else {

        summary.textContent = "No high-risk URLs detected";

        description.textContent =
            "No high-risk classifications have been recorded in the current scan history.";

    }
}



    // LOAD SCAN HISTORY
    async function loadHistory() {

        const historyBody = document.getElementById("historyBody");

        try {

            const response = await fetch("/api/history");

            if (!response.ok) {
                throw new Error("Could not load scan history.");
            }

            const data = await response.json();

            if (!data.success) {
                throw new Error("History request failed.");
            }

            historyBody.replaceChildren();

            if (data.history.length === 0) {

                const row = document.createElement("tr");
                const cell = createElement(
                    "td",
                    "empty-state",
                    "No scans performed yet. Analyze a URL to get started."
                );

                cell.colSpan = 4;
                row.appendChild(cell);
                historyBody.appendChild(row);

                return;
            }

            data.history.forEach(scan => {

                const row = document.createElement("tr");

                const urlCell = createElement(
                    "td",
                    "",
                    scan.hostname
                );

                const scoreCell = createElement(
                    "td",
                    "history-score",
                    scan.risk_score + " / 100"
                );

                const riskCell = document.createElement("td");

                const badge = createElement(
                    "span",
                    "risk-badge",
                    scan.risk_level
                );

                badge.classList.add(
                    "risk-" + scan.risk_level.toLowerCase()
                );

                riskCell.appendChild(badge);

                const dateCell = createElement(
                    "td",
                    "",
                    new Date(scan.scanned_at).toLocaleString("en-IN")
                );

                row.append(
                    urlCell,
                    scoreCell,
                    riskCell,
                    dateCell
                );

                historyBody.appendChild(row);

            });

        } catch (error) {

            console.error("History error:", error);

            historyBody.replaceChildren();

            const row = document.createElement("tr");
            const cell = createElement(
                "td",
                "empty-state",
                "Unable to retrieve scan history."
            );

            cell.colSpan = 4;
            row.appendChild(cell);
            historyBody.appendChild(row);
        }
    }


    // DISPLAY SCAN RESULT
    function displayResult(result) {
        latestResult = result;
        resultSection.classList.remove("hidden");

        const score = result.risk_score;
        const risk = result.risk_level;

        document.getElementById("riskScore").textContent = score;

        document.getElementById("resultUrl").textContent =
            result.url;

        document.getElementById("resultHostname").textContent =
            result.hostname;

        document.getElementById("resultRisk").textContent =
            risk;

        document.getElementById("indicatorCount").textContent =
            result.total_indicators;

        document.getElementById("findingsCount").textContent =
            result.total_indicators + " indicators";


        // Risk badge
        const badge = document.getElementById("riskBadge");

        badge.textContent = risk + " RISK";

        badge.className =
            "risk-badge risk-" + risk.toLowerCase();


        // Risk score circle
        const circle = document.getElementById("scoreCircle");

        let color = "#22c55e";

        if (risk === "High") {
            color = "#f87171";
        } else if (risk === "Medium") {
            color = "#fbbf24";
        }

        circle.style.background =
            `conic-gradient(${color} ${score * 3.6}deg, #263950 0deg)`;


        // Display findings safely
        const findingsList = document.getElementById("findingsList");

        findingsList.replaceChildren();

        result.findings.forEach(finding => {

            const item = document.createElement("div");

            const severity = finding.severity.toLowerCase();

            item.className = "finding finding-" + severity;

            const content = document.createElement("div");

            const heading = createElement(
                "strong",
                "",
                finding.indicator
            );

            const description = createElement(
                "p",
                "",
                finding.description
            );

            content.append(heading, description);

            const points = createElement(
                "span",
                "finding-points",
                "+" + finding.points + " pts"
            );

            if (finding.points === 0) {
                points.textContent = "INFO";
            }

            item.append(content, points);

            findingsList.appendChild(item);

        });

        refreshIcons();

        resultSection.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }


    // URL SCANNING
    scanForm.addEventListener("submit", async (event) => {

        event.preventDefault();

        const url = urlInput.value.trim();

        if (!url) {
    errorMessage.textContent = "Please enter a URL.";
    errorMessage.classList.remove("hidden");
    urlInput.focus();
    return;
}

        errorMessage.classList.add("hidden");
        resultSection.classList.add("hidden");

        loadingState.classList.remove("hidden");

        scanButton.disabled = true;
        scanButton.textContent = "Analyzing...";

        try {

            const response = await fetch("/api/scan", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url: url
                })

            });

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(
                    data.error || "Unable to analyze URL."
                );
            }

            displayResult(data.result);

            // Refresh dashboard information
            await Promise.all([
                loadStatistics(),
                loadHistory()
            ]);

        } catch (error) {

            errorMessage.textContent = error.message;

            errorMessage.classList.remove("hidden");

        } finally {

            loadingState.classList.add("hidden");

            scanButton.disabled = false;

            scanButton.innerHTML =
                '<i data-lucide="search"></i> Analyze URL';

            refreshIcons();
        }

    });

    
// EXPORT SCAN REPORT
document.getElementById("exportButton")
    .addEventListener("click", () => {

        if (!latestResult) return;

        const report = {
            application: "PhishGuard",
            report_type: "URL Security Analysis",
            generated_at: new Date().toISOString(),

            scan_details: {
                url: latestResult.url,
                hostname: latestResult.hostname,
                risk_score: latestResult.risk_score,
                risk_level: latestResult.risk_level,
                total_indicators: latestResult.total_indicators
            },

            security_findings: latestResult.findings,

            disclaimer:
                "Heuristic assessment only. This report does not guarantee website safety."
        };

        const jsonContent = JSON.stringify(report, null, 4);

        const blob = new Blob(
            [jsonContent],
            { type: "application/json" }
        );

        const downloadUrl = URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = downloadUrl;

        link.download = `PhishGuard_Report_${new Date().toISOString().slice(0,10)}.json`;

        document.body.appendChild(link);

        link.click();

        link.remove();

        setTimeout(() => {
    URL.revokeObjectURL(downloadUrl);
}, 1000);

    });

    // REFRESH HISTORY
document.getElementById("refreshButton")
    .addEventListener("click", async () => {

        const button = document.getElementById("refreshButton");

        button.disabled = true;

        try {
            await Promise.all([
                loadStatistics(),
                loadHistory()
            ]);
        } finally {
            button.disabled = false;
        }
    });


    // INITIAL DASHBOARD LOAD
    loadStatistics();
    loadHistory();

});
