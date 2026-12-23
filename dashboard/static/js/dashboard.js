
"use strict";

const $ = (id) => document.getElementById(id);

let incidents = [];

const colors = {
    HIGH: "#f87171",
    MEDIUM: "#fbbf24",
    LOW: "#4ade80"
};

async function api(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(
            data.error || "Request failed"
        );
    }

    return data;
}

function setText(id, value) {
    $(id).textContent = value;
}

function drawSeverityChart(distribution) {
    const canvas = $("severity-chart");
    const ctx = canvas.getContext("2d");

    ctx.clearRect(0, 0, canvas.width, canvas.height);

    const entries = Object.entries(distribution);
    const total = entries.reduce(
        (sum, [, value]) => sum + Number(value), 0
    );

    const x = canvas.width / 2;
    const y = canvas.height / 2;

    let angle = -Math.PI / 2;

    ctx.lineWidth = 28;

    ctx.beginPath();
    ctx.strokeStyle = "#334155";
    ctx.arc(x, y, 75, 0, Math.PI * 2);
    ctx.stroke();

    if (total > 0) {
        for (const [severity, value] of entries) {
            const end = angle +
                (value / total) * Math.PI * 2;

            ctx.beginPath();
            ctx.strokeStyle =
                colors[severity] || "#94a3b8";

            ctx.arc(x, y, 75, angle, end);
            ctx.stroke();

            angle = end;
        }
    }

    ctx.textAlign = "center";
    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 30px sans-serif";
    ctx.fillText(total, x, y);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px sans-serif";
    ctx.fillText("Incidents", x, y + 22);

    const legend = $("severity-legend");
    legend.replaceChildren();

    for (const [severity, value] of entries) {
        const item = document.createElement("span");

        item.textContent = `${severity}: ${value}`;

        legend.appendChild(item);
    }
}

function drawAttackChart(distribution) {
    const canvas = $("attack-chart");
    const ctx = canvas.getContext("2d");

    const entries = Object.entries(distribution)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6);

    canvas.height = Math.max(
        220,
        entries.length * 35 + 20
    );

    ctx.clearRect(0, 0, canvas.width, canvas.height);

    if (!entries.length) {
        ctx.fillStyle = "#94a3b8";
        ctx.font = "13px sans-serif";
        ctx.textAlign = "center";

        ctx.fillText(
            "Run a scan to view attack indicators",
            canvas.width / 2,
            100
        );

        return;
    }

    const maximum = Math.max(
        ...entries.map(([, value]) => value)
    );

    entries.forEach(([name, value], index) => {
        const y = index * 35 + 15;

        ctx.font = "11px sans-serif";
        ctx.fillStyle = "#e2e8f0";
        ctx.textAlign = "left";

        ctx.fillText(name.slice(0, 22), 5, y + 10);

        ctx.fillStyle = "#334155";
        ctx.fillRect(155, y, 125, 13);

        ctx.fillStyle = "#38bdf8";
        ctx.fillRect(
            155,
            y,
            (value / maximum) * 125,
            13
        );

        ctx.fillStyle = "#e2e8f0";
        ctx.fillText(value, 290, y + 11);
    });
}

function renderIncidents() {
    const search = $("search").value.toLowerCase();
    const severity = $("severity-filter").value;
    const tbody = $("incident-table");

    tbody.replaceChildren();

    const filtered = incidents.filter((item) => {
        const attacks = item.findings
            .map((finding) => finding.attack_type)
            .join(" ");

        const searchable =
            `${item.ip} ${attacks}`.toLowerCase();

        return searchable.includes(search) &&
            (!severity || item.severity === severity);
    });

    if (!filtered.length) {
        const row = tbody.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 5;
        cell.textContent = "No matching incidents";

        return;
    }

    for (const incident of filtered) {
        const row = tbody.insertRow();

        row.insertCell().textContent = incident.ip;

        row.insertCell().textContent =
            incident.findings
                .map((finding) => finding.attack_type)
                .join(", ");

        const severityCell = row.insertCell();
        const badge = document.createElement("span");

        badge.className = "severity";

        if (["HIGH", "MEDIUM", "LOW"].includes(
            incident.severity
        )) {
            badge.classList.add(
                `severity-${incident.severity.toLowerCase()}`
            );
        }

        badge.textContent = incident.severity;
        severityCell.appendChild(badge);

        row.insertCell().textContent =
            incident.known_malicious ? "Listed" : "No match recorded";

        row.insertCell().textContent =
            incident.timestamp || "Unavailable";
    }
}

async function refreshDashboard() {
    const [stats, history] = await Promise.all([
        api("/api/statistics"),
        api("/api/incidents?limit=100")
    ]);

    setText("total-logs", stats.total_logs || 0);
    setText("total-incidents", stats.total_incidents || 0);
    setText("unique-ips", stats.unique_ips || 0);
    setText("total-scans", stats.total_scans || 0);

    incidents = history;

    drawSeverityChart(
        stats.severity_distribution || {}
    );

    renderIncidents();
}

function renderReports(downloads) {
    const container = $("report-links");

    container.replaceChildren();

    for (const report of downloads) {
        const link = document.createElement("a");

        link.href = report.url;
        link.className = "report-link";
        link.textContent =
            `Download ${report.format.toUpperCase()}`;

        container.appendChild(link);
    }
}

$("log-file").addEventListener("change", (event) => {
    const file = event.target.files[0];

    setText(
        "selected-file",
        file ? file.name : "No file selected"
    );
});

$("upload-form").addEventListener(
    "submit",
    async (event) => {
        event.preventDefault();

        const file = $("log-file").files[0];

        if (!file) {
            setText("scan-status", "Select a log file.");
            return;
        }

        if (file.size > 5 * 1024 * 1024) {
            setText("scan-status", "File exceeds 5 MB.");
            return;
        }

        const button = $("scan-button");

        button.disabled = true;
        button.textContent = "Analyzing...";

        setText("scan-status", "Security scan in progress.");

        const form = new FormData();

        form.append("file", file);

        const token = document.querySelector(
            'meta[name="csrf-token"]'
        ).content;

        try {
            const report = await api("/api/scan", {
                method: "POST",
                headers: {
                    "X-CSRF-Token": token
                },
                body: form
            });

            drawAttackChart(
                report.statistics.attack_distribution
            );

            renderReports(report.downloads);

            setText(
                "scan-status",
                `Scan completed: ${report.statistics.total_incidents} ` +
                `indicators, ${report.statistics.invalid_logs} invalid logs.`
            );

            await refreshDashboard();

        } catch (error) {
            setText("scan-status", error.message);

        } finally {
            button.disabled = false;
            button.textContent = "Analyze Security Logs";
        }
    }
);

$("search").addEventListener(
    "input",
    renderIncidents
);

$("severity-filter").addEventListener(
    "change",
    renderIncidents
);

async function initialize() {
    drawAttackChart({});

    try {
        const health = await api("/api/health");

        setText(
            "system-status",
            `Engine ${health.status}`
        );

        await refreshDashboard();

    } catch (error) {
        setText("system-status", "Connection error");
        setText("scan-status", error.message);
    }
}

initialize();