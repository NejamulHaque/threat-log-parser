
/**
 * ThreatLog SOC Platform
 * Security Dashboard Controller
 *
 * Author: Nejamul Haque
 * Version: 2.0.0
 * Stage: 7.3 - Role-Based Access Control
 */

"use strict";

// ============================================================
// 1. APPLICATION CONFIGURATION
// ============================================================

const CONFIG = Object.freeze({
    MAX_FILE_SIZE: 5 * 1024 * 1024,
    REQUEST_TIMEOUT: 15000,
    SCAN_TIMEOUT: 120000,
    REFRESH_INTERVAL: 30000,
    INCIDENT_LIMIT: 100,

    ALLOWED_EXTENSIONS: Object.freeze([
        ".log",
        ".txt",
        ".json",
        ".jsonl"
    ]),

    API: Object.freeze({
        HEALTH: "/api/health",
        STATISTICS: "/api/statistics",
        INCIDENTS: "/api/incidents",
        SCAN: "/api/scan"
    })
});


// ============================================================
// 2. APPLICATION STATE
// ============================================================

const state = {
    incidents: [],
    statistics: null,
    latestReport: null,
    isScanning: false,
    isRefreshing: false,
    sessionExpired: false,
    refreshTimer: null
};


// ============================================================
// 3. DOM REFERENCES
// ============================================================

const elements = {
    totalLogs: document.getElementById("total-logs"),
    totalIncidents: document.getElementById("total-incidents"),
    uniqueIps: document.getElementById("unique-ips"),
    totalScans: document.getElementById("total-scans"),

    uploadForm: document.getElementById("upload-form"),
    logFile: document.getElementById("log-file"),
    selectedFile: document.getElementById("selected-file"),
    scanButton: document.getElementById("scan-button"),
    scanStatus: document.getElementById("scan-status"),

    severityChart: document.getElementById("severity-chart"),
    severityLegend: document.getElementById("severity-legend"),
    attackChart: document.getElementById("attack-chart"),

    search: document.getElementById("search"),
    severityFilter: document.getElementById("severity-filter"),
    incidentTable: document.getElementById("incident-table"),

    reportLinks: document.getElementById("report-links"),
    systemStatus: document.getElementById("system-status"),

    csrfToken: document.querySelector(
        'meta[name="csrf-token"]'
    )?.content || ""
};


// ============================================================
// 4. CHART COLORS
// ============================================================

const COLORS = Object.freeze({
    CRITICAL: "#dc2626",
    HIGH: "#f87171",
    MEDIUM: "#fbbf24",
    LOW: "#4ade80",
    NONE: "#64748b",

    BLUE: "#38bdf8",
    PURPLE: "#a78bfa",
    CYAN: "#22d3ee",
    ORANGE: "#fb923c",

    TEXT: "#e2e8f0",
    MUTED: "#94a3b8",
    GRID: "#263449"
});


// ============================================================
// 5. UTILITY FUNCTIONS
// ============================================================

function setText(element, value) {
    if (element) {
        element.textContent = String(value ?? "");
    }
}


function formatNumber(value) {
    const number = Number(value);

    if (!Number.isFinite(number)) {
        return "0";
    }

    return new Intl.NumberFormat("en-IN").format(number);
}


function formatFileSize(bytes) {
    if (bytes < 1024) {
        return `${bytes} B`;
    }

    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(1)} KB`;
    }

    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}


function formatTimestamp(value) {
    if (!value) {
        return "—";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return String(value);
    }

    return date.toLocaleString("en-IN");
}


function normalizeSeverity(value) {
    const severity = String(value || "NONE").toUpperCase();

    const allowed = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "NONE"
    ];

    return allowed.includes(severity)
        ? severity
        : "NONE";
}


function createElement(tag, className, content) {
    const element = document.createElement(tag);

    if (className) {
        element.className = className;
    }

    if (content !== undefined) {
        element.textContent = String(content);
    }

    return element;
}


function getAttackTypes(incident) {
    if (!Array.isArray(incident.findings)) {
        return [];
    }

    return [
        ...new Set(
            incident.findings
                .map(finding => finding?.attack_type)
                .filter(value => typeof value === "string")
        )
    ];
}


function getReputation(incident) {
    if (incident.known_malicious) {
        return "FLAGGED";
    }

    const reputation =
        typeof incident.reputation === "string"
            ? incident.reputation
            : incident.reputation?.reputation;

    const normalized = String(
        reputation || "UNKNOWN"
    ).toUpperCase();

    const allowed = [
        "FLAGGED",
        "NOT_LISTED",
        "UNKNOWN",
        "INVALID"
    ];

    return allowed.includes(normalized)
        ? normalized
        : "UNKNOWN";
}


// ============================================================
// 6. API ERROR HANDLING
// ============================================================

class APIError extends Error {
    constructor(message, status) {
        super(message);

        this.name = "APIError";
        this.status = status;
    }
}


function handleSessionExpired() {
    if (state.sessionExpired) {
        return;
    }

    state.sessionExpired = true;

    if (state.refreshTimer !== null) {
        window.clearInterval(state.refreshTimer);
        state.refreshTimer = null;
    }

    setText(
        elements.systemStatus,
        "Session expired"
    );

    setScanStatus(
        "Your session has expired. Please sign in again.",
        "error"
    );

    window.location.assign("/login");
}


// ============================================================
// 7. SECURE API CLIENT
// ============================================================

async function apiRequest(
    url,
    options = {},
    timeout = CONFIG.REQUEST_TIMEOUT
) {
    const controller = new AbortController();

    const timer = window.setTimeout(
        () => controller.abort(),
        timeout
    );

    try {
        const headers = new Headers(options.headers || {});

        headers.set("Accept", "application/json");

        const response = await fetch(url, {
            ...options,
            headers,
            credentials: "same-origin",
            cache: "no-store",
            signal: controller.signal
        });

        const contentType =
            response.headers.get("content-type") || "";

        let data = null;

        if (contentType.includes("application/json")) {
            data = await response.json();
        }

        if (response.status === 401) {
            handleSessionExpired();

            throw new APIError(
                "Authentication required.",
                401
            );
        }

        // Handle an authentication redirect to a login page.
        if (response.redirected) {
            const destination = new URL(response.url);

            if (
                destination.origin === window.location.origin &&
                destination.pathname === "/login"
            ) {
                handleSessionExpired();

                throw new APIError(
                    "Authentication required.",
                    401
                );
            }
        }

        if (response.status === 403) {
            throw new APIError(
                data?.error || "Access denied.",
                403
            );
        }

        if (response.status === 413) {
            throw new APIError(
                "The request exceeds the 5 MB limit.",
                413
            );
        }

        if (response.status === 429) {
            throw new APIError(
                "Too many requests. Please try again later.",
                429
            );
        }

        if (!response.ok) {
            throw new APIError(
                data?.error ||
                `Request failed (${response.status}).`,
                response.status
            );
        }

        if (data === null) {
            throw new APIError(
                "Unexpected server response.",
                response.status
            );
        }

        return data;

    } catch (error) {
        if (error.name === "AbortError") {
            throw new APIError(
                "Request timed out. Check the server before retrying.",
                408
            );
        }

        if (error instanceof APIError) {
            throw error;
        }

        throw new APIError(
            "Unable to communicate with the server.",
            0
        );

    } finally {
        window.clearTimeout(timer);
    }
}


// ============================================================
// 8. SYSTEM HEALTH MONITORING
// ============================================================

async function checkSystemHealth() {
    if (!elements.systemStatus) {
        return;
    }

    try {
        const health = await apiRequest(
            CONFIG.API.HEALTH
        );

        if (health.status === "online") {
            setText(
                elements.systemStatus,
                "System Online"
            );

            elements.systemStatus.classList.remove(
                "status-offline"
            );

            elements.systemStatus.classList.add(
                "status-online"
            );

        } else {
            throw new Error("Unexpected health status.");
        }

    } catch {
        if (state.sessionExpired) {
            return;
        }

        setText(
            elements.systemStatus,
            "System Unavailable"
        );

        elements.systemStatus.classList.remove(
            "status-online"
        );

        elements.systemStatus.classList.add(
            "status-offline"
        );
    }
}


// ============================================================
// 9. DASHBOARD STATISTICS
// ============================================================

async function loadStatistics() {
    const statistics = await apiRequest(
        CONFIG.API.STATISTICS
    );

    state.statistics = statistics;

    setText(
        elements.totalLogs,
        formatNumber(statistics.total_logs)
    );

    setText(
        elements.totalIncidents,
        formatNumber(statistics.total_incidents)
    );

    setText(
        elements.uniqueIps,
        formatNumber(statistics.unique_ips)
    );

    setText(
        elements.totalScans,
        formatNumber(statistics.total_scans)
    );

    renderSeverityChart(
        statistics.severity_distribution || {}
    );
}


// ============================================================
// 10. INCIDENT HISTORY
// ============================================================

async function loadIncidents() {
    const incidents = await apiRequest(
        `${CONFIG.API.INCIDENTS}?limit=${CONFIG.INCIDENT_LIMIT}`
    );

    if (!Array.isArray(incidents)) {
        throw new APIError(
            "Invalid incident data received.",
            200
        );
    }

    state.incidents = incidents;

    renderIncidents();

    // Attack distribution is calculated from the latest
    // available incident records, not the entire database.
    renderAttackChart(
        calculateAttackDistribution(incidents)
    );
}


// ============================================================
// 11. INCIDENT FILTERING
// ============================================================

function filterIncidents() {
    const searchTerm = (
        elements.search?.value || ""
    ).trim().toLowerCase();

    const selectedSeverity = (
        elements.severityFilter?.value || "all"
    ).toUpperCase();

    return state.incidents.filter(incident => {
        const severity = normalizeSeverity(
            incident.severity
        );

        const attackTypes = getAttackTypes(incident);

        const searchableText = [
            incident.ip,
            incident.line_number,
            incident.timestamp,
            severity,
            getReputation(incident),
            ...attackTypes
        ]
            .join(" ")
            .toLowerCase();

        const matchesSearch =
            !searchTerm ||
            searchableText.includes(searchTerm);

        const matchesSeverity =
            selectedSeverity === "ALL" ||
            severity === selectedSeverity;

        return matchesSearch && matchesSeverity;
    });
}


// ============================================================
// 12. SAFE INCIDENT TABLE RENDERING
// ============================================================

function createSeverityBadge(value) {
    const severity = normalizeSeverity(value);

    return createElement(
        "span",
        `severity-badge severity-${severity.toLowerCase()}`,
        severity
    );
}


function createReputationBadge(incident) {
    const reputation = getReputation(incident);

    const labels = {
        FLAGGED: "Flagged",
        NOT_LISTED: "Not listed",
        UNKNOWN: "Unknown",
        INVALID: "Invalid"
    };

    return createElement(
        "span",
        `reputation-badge reputation-${reputation.toLowerCase()}`,
        labels[reputation]
    );
}


function renderEmptyTable(message) {
    if (!elements.incidentTable) {
        return;
    }

    const row = document.createElement("tr");

    const cell = createElement(
        "td",
        "empty-state",
        message
    );

    cell.colSpan = 6;

    row.appendChild(cell);

    elements.incidentTable.replaceChildren(row);
}


function renderIncidents() {
    if (!elements.incidentTable) {
        return;
    }

    const incidents = filterIncidents();

    if (incidents.length === 0) {
        renderEmptyTable(
            state.incidents.length === 0
                ? "No security incidents recorded."
                : "No incidents match the selected filters."
        );

        return;
    }

    const fragment = document.createDocumentFragment();

    incidents.forEach(incident => {
        const row = document.createElement("tr");

        // Column 1: Line number
        row.appendChild(
            createElement(
                "td",
                "line-number",
                incident.line_number ?? "—"
            )
        );

        // Column 2: Source IP
        row.appendChild(
            createElement(
                "td",
                "source-ip",
                incident.ip || "Unknown"
            )
        );

        // Column 3: Timestamp
        row.appendChild(
            createElement(
                "td",
                "incident-timestamp",
                formatTimestamp(incident.timestamp)
            )
        );

        // Column 4: Attack types
        const attackCell = document.createElement("td");

        const attackTypes = getAttackTypes(incident);

        if (attackTypes.length === 0) {
            attackCell.textContent = "Unknown";
        } else {
            attackTypes.forEach(attack => {
                attackCell.appendChild(
                    createElement(
                        "span",
                        "attack-tag",
                        attack
                    )
                );
            });
        }

        row.appendChild(attackCell);

        // Column 5: Severity
        const severityCell = document.createElement("td");

        severityCell.appendChild(
            createSeverityBadge(incident.severity)
        );

        row.appendChild(severityCell);

        // Column 6: IP reputation
        const reputationCell = document.createElement("td");

        reputationCell.appendChild(
            createReputationBadge(incident)
        );

        row.appendChild(reputationCell);

        fragment.appendChild(row);
    });

    elements.incidentTable.replaceChildren(fragment);
}


// ============================================================
// 13. CANVAS CHART UTILITIES
// ============================================================

function prepareCanvas(canvas) {
    if (!canvas) {
        return null;
    }

    const context = canvas.getContext("2d");

    if (!context) {
        return null;
    }

    const width = canvas.width;
    const height = canvas.height;

    context.clearRect(0, 0, width, height);

    return {
        context,
        width,
        height
    };
}


function drawEmptyChart(canvas, message) {
    const chart = prepareCanvas(canvas);

    if (!chart) {
        return;
    }

    const { context, width, height } = chart;

    context.fillStyle = COLORS.MUTED;
    context.font = "14px system-ui, sans-serif";
    context.textAlign = "center";
    context.textBaseline = "middle";

    context.fillText(
        message,
        width / 2,
        height / 2,
        width - 20
    );
}


// ============================================================
// 14. SEVERITY DONUT CHART
// ============================================================

function renderSeverityChart(distribution = {}) {
    const chart = prepareCanvas(
        elements.severityChart
    );

    if (!chart) {
        return;
    }

    const { context, width, height } = chart;

    const severityLevels = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "NONE"
    ];

    const entries = severityLevels
        .map(severity => ({
            severity,
            count: Math.max(
                0,
                Number(distribution[severity]) || 0
            )
        }))
        .filter(item => item.count > 0);

    const total = entries.reduce(
        (sum, item) => sum + item.count,
        0
    );

    renderSeverityLegend(entries, total);

    if (total === 0) {
        drawEmptyChart(
            elements.severityChart,
            "No severity data available"
        );

        return;
    }

    const centerX = width / 2;
    const centerY = height / 2;

    const radius = Math.min(
        width,
        height
    ) * 0.34;

    const thickness = radius * 0.28;

    // Background ring
    context.beginPath();

    context.arc(
        centerX,
        centerY,
        radius,
        0,
        Math.PI * 2
    );

    context.strokeStyle = COLORS.GRID;
    context.lineWidth = thickness;
    context.stroke();

    let startAngle = -Math.PI / 2;

    entries.forEach(item => {
        const angle =
            (item.count / total) * Math.PI * 2;

        context.beginPath();

        context.arc(
            centerX,
            centerY,
            radius,
            startAngle,
            startAngle + angle
        );

        context.strokeStyle = COLORS[item.severity];
        context.lineWidth = thickness;
        context.stroke();

        startAngle += angle;
    });

    // Center statistics
    context.textAlign = "center";
    context.textBaseline = "middle";

    context.fillStyle = COLORS.TEXT;
    context.font = "bold 32px system-ui, sans-serif";

    context.fillText(
        formatNumber(total),
        centerX,
        centerY - 8,
        radius * 1.4
    );

    context.fillStyle = COLORS.MUTED;
    context.font = "13px system-ui, sans-serif";

    context.fillText(
        "Total Incidents",
        centerX,
        centerY + 22
    );
}


// ============================================================
// 15. SEVERITY LEGEND
// ============================================================

function renderSeverityLegend(entries, total) {
    if (!elements.severityLegend) {
        return;
    }

    const fragment = document.createDocumentFragment();

    entries.forEach(item => {
        const legendItem = createElement(
            "div",
            "legend-item"
        );

        const indicator = createElement(
            "span",
            `legend-dot legend-${item.severity.toLowerCase()}`
        );

        indicator.setAttribute(
            "aria-hidden",
            "true"
        );

        const percentage = total > 0
            ? ((item.count / total) * 100).toFixed(1)
            : "0";

        const label = createElement(
            "span",
            "legend-label",
            `${item.severity}: ${formatNumber(item.count)} (${percentage}%)`
        );

        legendItem.append(indicator, label);

        fragment.appendChild(legendItem);
    });

    if (entries.length === 0) {
        fragment.appendChild(
            createElement(
                "span",
                "empty-state",
                "No incidents to classify."
            )
        );
    }

    elements.severityLegend.replaceChildren(fragment);
}


// ============================================================
// 16. ATTACK DISTRIBUTION CALCULATION
// ============================================================

function calculateAttackDistribution(incidents) {
    const distribution = Object.create(null);

    incidents.forEach(incident => {
        if (!Array.isArray(incident.findings)) {
            return;
        }

        incident.findings.forEach(finding => {
            const attack = finding?.attack_type;

            if (typeof attack !== "string" || !attack) {
                return;
            }

            distribution[attack] =
                (distribution[attack] || 0) + 1;
        });
    });

    return distribution;
}


// ============================================================
// 17. ATTACK DISTRIBUTION BAR CHART
// ============================================================

function renderAttackChart(distribution = {}) {
    const chart = prepareCanvas(
        elements.attackChart
    );

    if (!chart) {
        return;
    }

    const { context, width, height } = chart;

    const entries = Object.entries(distribution)
        .map(([name, count]) => [
            name,
            Number(count) || 0
        ])
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 6);

    if (entries.length === 0) {
        drawEmptyChart(
            elements.attackChart,
            "No attack data available"
        );

        return;
    }

    const palette = [
        COLORS.BLUE,
        COLORS.PURPLE,
        COLORS.CYAN,
        COLORS.ORANGE,
        COLORS.HIGH,
        COLORS.LOW
    ];

    const maxValue = Math.max(
        ...entries.map(([, count]) => count)
    );

    const padding = 15;
    const rowHeight =
        (height - padding * 2) / entries.length;

    const barHeight = Math.min(
        12,
        rowHeight * 0.30
    );

    const barWidth = width - padding * 2;

    entries.forEach(([name, count], index) => {
        const y = padding + index * rowHeight;

        context.font = "12px system-ui, sans-serif";
        context.textBaseline = "top";
        context.textAlign = "left";
        context.fillStyle = COLORS.TEXT;

        context.fillText(
            name.replaceAll("_", " "),
            padding,
            y,
            barWidth - 55
        );

        context.textAlign = "right";

        context.fillText(
            formatNumber(count),
            width - padding,
            y
        );

        const barY = y + 18;

        // Background track
        context.fillStyle = COLORS.GRID;

        context.fillRect(
            padding,
            barY,
            barWidth,
            barHeight
        );

        // Actual attack count
        context.fillStyle = palette[
            index % palette.length
        ];

        context.fillRect(
            padding,
            barY,
            (count / maxValue) * barWidth,
            barHeight
        );
    });
}


// ============================================================
// 18. FILE VALIDATION
// ============================================================

function validateFile(file) {
    if (!file) {
        return {
            valid: false,
            message: "Please select a log file."
        };
    }

    const filename = file.name.toLowerCase();

    const validExtension =
        CONFIG.ALLOWED_EXTENSIONS.some(
            extension => filename.endsWith(extension)
        );

    if (!validExtension) {
        return {
            valid: false,
            message: "Unsupported file type. Use LOG, TXT, JSON or JSONL."
        };
    }

    if (file.size === 0) {
        return {
            valid: false,
            message: "The selected file is empty."
        };
    }

    if (file.size >= CONFIG.MAX_FILE_SIZE) {
        return {
            valid: false,
            message: "Select a file smaller than 5 MB."
        };
    }

    return {
        valid: true,
        message: "File ready for analysis."
    };
}


// ============================================================
// 19. SCAN STATUS MANAGEMENT
// ============================================================

function setScanStatus(message, type = "info") {
    if (!elements.scanStatus) {
        return;
    }

    const allowedTypes = [
        "info",
        "success",
        "error",
        "warning",
        "loading"
    ];

    const statusType = allowedTypes.includes(type)
        ? type
        : "info";

    elements.scanStatus.classList.remove(
        ...allowedTypes.map(value => `scan-${value}`)
    );

    elements.scanStatus.classList.add(
        `scan-${statusType}`
    );

    setText(
        elements.scanStatus,
        message
    );
}


function setScanningState(scanning) {
    state.isScanning = scanning;

    if (elements.scanButton) {
        elements.scanButton.disabled = scanning;

        setText(
            elements.scanButton,
            scanning
                ? "Analyzing Security Logs..."
                : "Analyze Security Logs"
        );
    }

    if (elements.logFile) {
        elements.logFile.disabled = scanning;
    }

    if (elements.uploadForm) {
        elements.uploadForm.setAttribute(
            "aria-busy",
            String(scanning)
        );
    }
}


// ============================================================
// 20. FILE SELECTION HANDLER
// ============================================================

function handleFileSelection() {
    const file = elements.logFile?.files?.[0];

    if (!file) {
        setText(
            elements.selectedFile,
            "No file selected"
        );

        setScanStatus("Ready for analysis.");

        return;
    }

    const validation = validateFile(file);

    if (!validation.valid) {
        setScanStatus(
            validation.message,
            "error"
        );

        elements.logFile.value = "";

        setText(
            elements.selectedFile,
            "No valid file selected"
        );

        return;
    }

    setText(
        elements.selectedFile,
        `${file.name} · ${formatFileSize(file.size)}`
    );

    setScanStatus(
        validation.message,
        "success"
    );
}


// ============================================================
// 21. SECURE REPORT DOWNLOAD VALIDATION
// ============================================================

function validateReportDownload(download) {
    if (!download || typeof download.url !== "string") {
        return null;
    }

    try {
        const url = new URL(
            download.url,
            window.location.origin
        );

        // Only allow downloads from this application.
        if (url.origin !== window.location.origin) {
            return null;
        }

        if (url.username || url.password) {
            return null;
        }

        const pattern =
            /^\/api\/reports\/threat_report_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(json|csv|html)$/i;

        if (!pattern.test(url.pathname)) {
            return null;
        }

        if (url.search || url.hash) {
            return null;
        }

        const format = url.pathname
            .split(".")
            .pop()
            .toUpperCase();

        return {
            url: url.pathname,
            format
        };

    } catch {
        return null;
    }
}


// ============================================================
// 22. REPORT DOWNLOAD RENDERING
// ============================================================

function renderReports(downloads = []) {
    // Viewer accounts do not receive this element.
    if (!elements.reportLinks) {
        return;
    }

    const fragment = document.createDocumentFragment();

    if (Array.isArray(downloads)) {
        downloads.forEach(download => {
            const validated =
                validateReportDownload(download);

            if (!validated) {
                return;
            }

            const link = createElement(
                "a",
                `report-link report-${validated.format.toLowerCase()}`,
                `Download ${validated.format} Report`
            );

            link.href = validated.url;

            link.setAttribute("download", "");

            fragment.appendChild(link);
        });
    }

    if (fragment.childNodes.length === 0) {
        fragment.appendChild(
            createElement(
                "p",
                "empty-state",
                "No downloadable reports available."
            )
        );
    }

    elements.reportLinks.replaceChildren(fragment);
}


// ============================================================
// 23. LOG SCANNING
// ============================================================

async function handleScan(event) {
    event.preventDefault();

    // Prevent duplicate submissions.
    if (state.isScanning || state.sessionExpired) {
        return;
    }

    const file = elements.logFile?.files?.[0];

    const validation = validateFile(file);

    if (!validation.valid) {
        setScanStatus(
            validation.message,
            "error"
        );

        return;
    }

    if (!elements.csrfToken) {
        setScanStatus(
            "Security token missing. Reload the dashboard.",
            "error"
        );

        return;
    }

    const formData = new FormData();

    formData.append(
        "file",
        file,
        file.name
    );

    setScanningState(true);

    setScanStatus(
        "Analyzing logs and correlating security incidents...",
        "loading"
    );

    try {
        const report = await apiRequest(
            CONFIG.API.SCAN,
            {
                method: "POST",

                headers: {
                    "X-CSRF-Token": elements.csrfToken
                },

                body: formData
            },
            CONFIG.SCAN_TIMEOUT
        );

        state.latestReport = report;

        const statistics = report.statistics || {};

        const incidentCount = Number(
            statistics.total_incidents
        ) || 0;

        const totalLogs = Number(
            statistics.total_logs
        ) || 0;

        const parsedLogs = Number(
            statistics.parsed_logs
        ) || 0;

        const invalidLogs = Number(
            statistics.invalid_logs
        ) || 0;

        // Generate protected report links.
        renderReports(report.downloads || []);

        // Refresh cumulative dashboard statistics.
        const refreshed = await refreshDashboard(true);

        if (!refreshed && !state.sessionExpired) {
            setScanStatus(
                "Scan completed, but dashboard refresh failed.",
                "warning"
            );

        } else if (parsedLogs === 0) {
            setScanStatus(
                "No valid log entries were parsed. Check the file format.",
                "warning"
            );

        } else if (incidentCount > 0) {
            setScanStatus(
                `Analysis completed: ${formatNumber(incidentCount)} ` +
                `incidents flagged across ${formatNumber(totalLogs)} logs. ` +
                `${formatNumber(invalidLogs)} invalid entries.`,
                "warning"
            );

        } else {
            setScanStatus(
                `Analysis completed. No threats flagged in ` +
                `${formatNumber(parsedLogs)} parsed logs.`,
                "success"
            );
        }

        elements.uploadForm?.reset();

        setText(
            elements.selectedFile,
            "No file selected"
        );

    } catch (error) {
        if (!state.sessionExpired) {
            setScanStatus(
                error.message || "Log analysis failed.",
                "error"
            );
        }

    } finally {
        setScanningState(false);
    }
}


// ============================================================
// 24. DASHBOARD REFRESH
// ============================================================

async function refreshDashboard(force = false) {
    if (state.sessionExpired) {
        return false;
    }

    if (state.isRefreshing) {
        return false;
    }

    if (state.isScanning && !force) {
        return false;
    }

    state.isRefreshing = true;

    try {
        const results = await Promise.allSettled([
            loadStatistics(),
            loadIncidents()
        ]);

        let success = true;

        results.forEach((result, index) => {
            if (result.status !== "rejected") {
                return;
            }

            success = false;

            if (
                index === 1 &&
                state.incidents.length === 0 &&
                !state.sessionExpired
            ) {
                renderEmptyTable(
                    "Unable to load security incidents."
                );
            }
        });

        return success;

    } finally {
        state.isRefreshing = false;
    }
}


// ============================================================
// 25. SIDEBAR NAVIGATION
// ============================================================

function initializeNavigation() {
    const navigationLinks = document.querySelectorAll(
        '.navigation a[href^="#"]'
    );

    navigationLinks.forEach(link => {
        link.addEventListener("click", () => {
            navigationLinks.forEach(item => {
                item.classList.remove("active");

                item.removeAttribute("aria-current");
            });

            link.classList.add("active");

            link.setAttribute(
                "aria-current",
                "location"
            );
        });
    });
}


// ============================================================
// 26. ROLE-SAFE EVENT LISTENERS
// ============================================================

function initializeEventListeners() {
    // Admin and Analyst only.
    // Optional chaining prevents errors for Viewer accounts.

    elements.uploadForm?.addEventListener(
        "submit",
        handleScan
    );

    elements.logFile?.addEventListener(
        "change",
        handleFileSelection
    );

    // Available to all authorized dashboard users.

    elements.search?.addEventListener(
        "input",
        renderIncidents
    );

    elements.severityFilter?.addEventListener(
        "change",
        renderIncidents
    );

    initializeNavigation();
}


// ============================================================
// 27. AUTOMATIC REFRESH
// ============================================================

function initializeAutoRefresh() {
    if (state.refreshTimer !== null) {
        window.clearInterval(state.refreshTimer);
    }

    state.refreshTimer = window.setInterval(
        async () => {
            if (
                document.hidden ||
                state.isScanning ||
                state.sessionExpired
            ) {
                return;
            }

            await Promise.allSettled([
                checkSystemHealth(),
                refreshDashboard()
            ]);
        },
        CONFIG.REFRESH_INTERVAL
    );

    document.addEventListener(
        "visibilitychange",
        () => {
            if (
                !document.hidden &&
                !state.isScanning &&
                !state.sessionExpired
            ) {
                void checkSystemHealth();
                void refreshDashboard();
            }
        }
    );
}


// ============================================================
// 28. APPLICATION INITIALIZATION
// ============================================================

async function initializeDashboard() {
    initializeEventListeners();

    drawEmptyChart(
        elements.severityChart,
        "Loading severity data..."
    );

    drawEmptyChart(
        elements.attackChart,
        "Loading attack data..."
    );

    await Promise.allSettled([
        checkSystemHealth(),
        refreshDashboard()
    ]);

    if (!state.sessionExpired) {
        initializeAutoRefresh();
    }
}


// ============================================================
// 29. APPLICATION ENTRY POINT
// ============================================================

if (document.readyState === "loading") {
    document.addEventListener(
        "DOMContentLoaded",
        initializeDashboard,
        { once: true }
    );

} else {
    void initializeDashboard();
}