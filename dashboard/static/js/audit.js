
"use strict";

/*
 * ThreatLog SOC Platform
 * Security Audit Center
 * Author: Nejamul Haque
 * Version: 2.0.0
 */

const CONFIG = Object.freeze({
    PAGE_SIZE: 25,
    REQUEST_TIMEOUT: 15000,
    STATISTICS_URL: "/api/admin/audit/statistics",
    LOGS_URL: "/api/admin/audit/logs",
});

const state = {
    page: 1,
    totalPages: 0,
    loading: false,
    filters: {},
};

const elements = {
    totalEvents: document.getElementById("total-events"),
    successfulLogins: document.getElementById("successful-logins"),
    failedLogins: document.getElementById("failed-logins"),
    accessDenied: document.getElementById("access-denied"),
    csrfFailures: document.getElementById("csrf-failures"),
    rateLimitViolations: document.getElementById(
        "rate-limit-violations"
    ),

    severityChart: document.getElementById("severity-chart"),
    eventChart: document.getElementById("event-chart"),

    filterForm: document.getElementById("filter-form"),
    eventFilter: document.getElementById("event-filter"),
    severityFilter: document.getElementById("severity-filter"),
    outcomeFilter: document.getElementById("outcome-filter"),
    usernameFilter: document.getElementById("username-filter"),

    refreshButton: document.getElementById("refresh-button"),
    resetFilters: document.getElementById("reset-filters"),

    tableBody: document.getElementById("audit-table-body"),
    status: document.getElementById("audit-status"),

    previousPage: document.getElementById("previous-page"),
    nextPage: document.getElementById("next-page"),
    pageIndicator: document.getElementById("page-indicator"),
    recordCount: document.getElementById("record-count"),

    dialog: document.getElementById("event-dialog"),
    eventDetails: document.getElementById("event-details"),
    closeDialog: document.getElementById("close-dialog"),
};

function createElement(tag, className, value) {
    const element = document.createElement(tag);

    if (className) {
        element.className = className;
    }

    if (value !== undefined && value !== null) {
        element.textContent = String(value);
    }

    return element;
}

function formatNumber(value) {
    const number = Number(value);

    return Number.isFinite(number)
        ? number.toLocaleString("en-IN")
        : "0";
}

function formatTimestamp(value) {
    if (!value) {
        return "—";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return String(value);
    }

    return date.toLocaleString("en-IN", {
        dateStyle: "medium",
        timeStyle: "medium",
    });
}

function setStatus(message, isError = false) {
    elements.status.textContent = message;

    elements.status.classList.toggle("error", isError);
}

async function apiRequest(url) {
    const controller = new AbortController();

    const timeout = setTimeout(
        () => controller.abort(),
        CONFIG.REQUEST_TIMEOUT
    );

    try {
        const response = await fetch(url, {
            method: "GET",
            credentials: "same-origin",
            cache: "no-store",
            headers: {
                Accept: "application/json",
            },
            signal: controller.signal,
        });

        if (response.status === 401) {
            window.location.assign("/login");

            throw new Error("Session expired.");
        }

        if (response.status === 403) {
            throw new Error("Administrator access required.");
        }

        if (response.status === 429) {
            throw new Error(
                "Rate limit exceeded. Please wait before retrying."
            );
        }

        if (!response.ok) {
            throw new Error(
                `Request failed with status ${response.status}.`
            );
        }

        return await response.json();

    } catch (error) {
        if (error.name === "AbortError") {
            throw new Error("Request timed out.");
        }

        throw error;

    } finally {
        clearTimeout(timeout);
    }
}

function renderBarChart(container, distribution, maxItems = 8) {
    container.replaceChildren();

    const entries = Object.entries(distribution || {})
        .map(([label, count]) => [
            label,
            Math.max(0, Number(count) || 0),
        ])
        .sort((a, b) => b[1] - a[1])
        .slice(0, maxItems);

    if (!entries.length) {
        container.appendChild(
            createElement("p", "empty-state", "No audit data.")
        );

        return;
    }

    const maxValue = Math.max(
        1,
        ...entries.map((entry) => entry[1])
    );

    for (const [label, count] of entries) {
        const row = createElement("div", "bar-row");

        const heading = createElement("div", "bar-label");

        heading.append(
            createElement("span", "", label),
            createElement("strong", "", formatNumber(count))
        );

        const meter = createElement("progress", "bar-meter");

        meter.max = maxValue;
        meter.value = count;

        meter.setAttribute(
            "aria-label",
            `${label}: ${count} events`
        );

        const severity = label.toLowerCase();

        if (["warning", "error", "critical"].includes(severity)) {
            meter.classList.add(severity);
        }

        row.append(heading, meter);

        container.appendChild(row);
    }
}

async function loadStatistics() {
    const data = await apiRequest(CONFIG.STATISTICS_URL);

    elements.totalEvents.textContent =
        formatNumber(data.total_events);

    elements.successfulLogins.textContent =
        formatNumber(data.successful_logins);

    elements.failedLogins.textContent =
        formatNumber(data.failed_logins);

    elements.accessDenied.textContent =
        formatNumber(data.access_denied);

    elements.csrfFailures.textContent =
        formatNumber(data.csrf_failures);

    elements.rateLimitViolations.textContent =
        formatNumber(data.rate_limit_violations);

    renderBarChart(
        elements.severityChart,
        data.severity_distribution,
        4
    );

    renderBarChart(
        elements.eventChart,
        data.event_distribution,
        8
    );
}

function createBadge(value) {
    const label = String(value || "UNKNOWN").toUpperCase();

    const allowed = [
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
        "SUCCESS",
        "FAILURE",
        "DENIED",
        "UNKNOWN",
    ];

    const safeLabel = allowed.includes(label)
        ? label
        : "UNKNOWN";

    return createElement(
        "span",
        `badge ${safeLabel.toLowerCase()}`,
        safeLabel
    );
}

function showEventDetails(event) {
    elements.eventDetails.replaceChildren();

    const fields = [
        ["Event ID", event.id],
        ["Timestamp", formatTimestamp(event.timestamp)],
        ["Event type", event.event_type],
        ["Username", event.username],
        ["User ID", event.user_id],
        ["Source IP", event.ip_address],
        ["Severity", event.severity],
        ["Outcome", event.outcome],
        ["Message", event.message],
    ];

    for (const [label, value] of fields) {
        const row = createElement(
            "div",
            "event-details-row"
        );

        row.append(
            createElement("span", "", label),
            createElement("strong", "", value ?? "—")
        );

        elements.eventDetails.appendChild(row);
    }

    const metadataTitle = createElement(
        "h3",
        "",
        "Event metadata"
    );

    const metadata = createElement(
        "pre",
        "metadata-block",
        JSON.stringify(event.metadata || {}, null, 2)
    );

    elements.eventDetails.append(
        metadataTitle,
        metadata
    );

    if (!elements.dialog.open) {
        elements.dialog.showModal();
    }
}

function renderEvents(events) {
    elements.tableBody.replaceChildren();

    if (!Array.isArray(events) || events.length === 0) {
        const row = createElement("tr");

        const cell = createElement(
            "td",
            "empty-state",
            "No matching audit events found."
        );

        cell.colSpan = 7;

        row.appendChild(cell);

        elements.tableBody.appendChild(row);

        return;
    }

    for (const event of events) {
        const row = createElement("tr");

        row.append(
            createElement(
                "td",
                "",
                formatTimestamp(event.timestamp)
            ),
            createElement(
                "td",
                "event-name",
                event.event_type
            ),
            createElement(
                "td",
                "",
                event.username
            ),
            createElement(
                "td",
                "",
                event.ip_address
            )
        );

        const severityCell = createElement("td");

        severityCell.appendChild(
            createBadge(event.severity)
        );

        const outcomeCell = createElement("td");

        outcomeCell.appendChild(
            createBadge(event.outcome)
        );

        const detailsCell = createElement("td");

        const detailsButton = createElement(
            "button",
            "secondary-button",
            "View"
        );

        detailsButton.type = "button";

        detailsButton.addEventListener(
            "click",
            () => showEventDetails(event)
        );

        detailsCell.appendChild(detailsButton);

        row.append(
            severityCell,
            outcomeCell,
            detailsCell
        );

        elements.tableBody.appendChild(row);
    }
}

function updatePagination(data) {
    state.page = Number(data.page) || 1;

    state.totalPages = Number(data.total_pages) || 0;

    elements.recordCount.textContent =
        `${formatNumber(data.total)} records`;

    elements.pageIndicator.textContent =
        `Page ${state.page} of ${Math.max(1, state.totalPages)}`;

    updateControls();
}

function updateControls() {
    elements.previousPage.disabled =
        state.loading || state.page <= 1;

    elements.nextPage.disabled =
        state.loading || state.page >= state.totalPages;

    elements.refreshButton.disabled = state.loading;

    elements.resetFilters.disabled = state.loading;

    for (const control of elements.filterForm.elements) {
        control.disabled = state.loading;
    }
}

function getFilters() {
    return {
        event_type: elements.eventFilter.value,
        severity: elements.severityFilter.value,
        outcome: elements.outcomeFilter.value,
        username: elements.usernameFilter.value.trim(),
    };
}

async function loadEvents() {
    const params = new URLSearchParams({
        page: String(state.page),
        limit: String(CONFIG.PAGE_SIZE),
    });

    for (const [key, value] of Object.entries(state.filters)) {
        if (value) {
            params.set(key, value);
        }
    }

    const data = await apiRequest(
        `${CONFIG.LOGS_URL}?${params.toString()}`
    );

    renderEvents(data.events);

    updatePagination(data);
}

async function refreshDashboard(includeStatistics = true) {
    if (state.loading) {
        return;
    }

    state.loading = true;

    updateControls();

    setStatus("Loading security audit data...");

    try {
        const tasks = [loadEvents()];

        if (includeStatistics) {
            tasks.push(loadStatistics());
        }

        const results = await Promise.allSettled(tasks);

        const failed = results.find(
            (result) => result.status === "rejected"
        );

        if (failed) {
            throw failed.reason;
        }

        setStatus(
            `Last updated: ${new Date().toLocaleTimeString("en-IN")}`
        );

    } catch (error) {
        setStatus(
            error.message || "Unable to load audit data.",
            true
        );

    } finally {
        state.loading = false;

        updateControls();
    }
}

elements.filterForm.addEventListener(
    "submit",
    (event) => {
        event.preventDefault();

        if (state.loading) {
            return;
        }

        state.filters = getFilters();

        state.page = 1;

        refreshDashboard(false);
    }
);

elements.resetFilters.addEventListener(
    "click",
    () => {
        elements.filterForm.reset();

        state.filters = {};

        state.page = 1;

        refreshDashboard(false);
    }
);

elements.previousPage.addEventListener(
    "click",
    () => {
        if (!state.loading && state.page > 1) {
            state.page -= 1;

            refreshDashboard(false);
        }
    }
);

elements.nextPage.addEventListener(
    "click",
    () => {
        if (!state.loading && state.page < state.totalPages) {
            state.page += 1;

            refreshDashboard(false);
        }
    }
);

elements.refreshButton.addEventListener(
    "click",
    () => refreshDashboard(true)
);

elements.closeDialog.addEventListener(
    "click",
    () => elements.dialog.close()
);

refreshDashboard();
