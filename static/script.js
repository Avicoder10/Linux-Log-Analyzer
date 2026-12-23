
console.log("Linux Log Analyzer Dashboard Loaded Successfully!");

document.addEventListener("DOMContentLoaded", function () {

    const searchInput = document.getElementById("logSearch");
    const exportButton = document.getElementById("exportCSV");

    const failedCount = document.getElementById("failedCount");
    const successCount = document.getElementById("successCount");
    const alertCount = document.getElementById("alertCount");

    const alertsContainer = document.getElementById("alertsContainer");
    const loginTableBody = document.getElementById("loginTableBody");
    const ipStatsBody = document.getElementById("ipStatsBody");

    // Database History Elements
    const databaseLoginCount = document.getElementById("databaseLoginCount");
    const databaseAlertCount = document.getElementById("databaseAlertCount");
    const databaseHistoryBody = document.getElementById("databaseHistoryBody");

    const monitorStatus = document.getElementById("monitorStatus");
    const chartCanvas = document.getElementById("loginChart");

    let loginChart = null;

    // Initialize Chart
    if (chartCanvas && typeof Chart !== "undefined") {

        loginChart = new Chart(chartCanvas, {
            type: "pie",

            data: {
                labels: ["Failed Logins", "Successful Logins"],

                datasets: [{
                    data: [
                        Number(chartCanvas.dataset.failed),
                        Number(chartCanvas.dataset.success)
                    ],
                    backgroundColor: ["#ef4444", "#22c55e"],
                    borderColor: "#172338",
                    borderWidth: 3
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,

                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            color: "#e5e7eb"
                        }
                    }
                }
            }
        });
    }

    // Login Search
    function filterLoginRows() {

        if (!searchInput || !loginTableBody) return;

        const searchValue = searchInput.value.toLowerCase();

        loginTableBody.querySelectorAll("tr").forEach(row => {

            row.style.display = row.textContent
                .toLowerCase()
                .includes(searchValue) ? "" : "none";

        });
    }

    if (searchInput) {
        searchInput.addEventListener("input", filterLoginRows);
    }

    // CSV Export
    if (exportButton) {

        exportButton.addEventListener("click", function () {

            const table = document.getElementById("loginTable");

            if (!table) return;

            const rows = Array.from(table.querySelectorAll("tr"));

            const csvData = rows.map(row => {

                const cells = Array.from(
                    row.querySelectorAll("th, td")
                );

                return cells.map(cell => {

                    const value = cell.innerText.replace(/"/g, '""');

                    return `"${value}"`;

                }).join(",");

            }).join("\n");

            const blob = new Blob(["\uFEFF" + csvData], {
                type: "text/csv;charset=utf-8;"
            });

            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");

            link.href = url;
            link.download = "security_report.csv";
            link.click();

            URL.revokeObjectURL(url);

        });
    }

    // Safe HTML element helper
    function createCell(value) {

        const cell = document.createElement("td");
        cell.textContent = value ?? "";

        return cell;
    }

    // Add MITRE ATT&CK Information
    function addMitreInformation(card, alert) {

        if (!alert.mitre_id) return;

        const mitreBox = document.createElement("div");
        mitreBox.className = "mitre-info";

        const heading = document.createElement("h3");
        heading.textContent = "MITRE ATT&CK Mapping";

        mitreBox.appendChild(heading);

        function addMitreParagraph(label, value) {

            const p = document.createElement("p");
            p.textContent = label + ": " + (value ?? "");
            mitreBox.appendChild(p);

        }

        addMitreParagraph("Technique ID", alert.mitre_id);
        addMitreParagraph("Technique", alert.mitre_name);
        addMitreParagraph("Tactic", alert.mitre_tactic);

        // Only allow official MITRE ATT&CK reference URLs
        if (
            typeof alert.mitre_url === "string" &&
            alert.mitre_url.startsWith(
                "https://attack.mitre.org/techniques/"
            )
        ) {

            const reference = document.createElement("p");
            const link = document.createElement("a");

            link.href = alert.mitre_url;
            link.textContent = "View on MITRE ATT&CK";
            link.target = "_blank";
            link.rel = "noopener noreferrer";

            reference.appendChild(document.createTextNode("Reference: "));
            reference.appendChild(link);

            mitreBox.appendChild(reference);
        }

        card.appendChild(mitreBox);
    }

    // Update Security Alerts
    function updateAlerts(alerts) {

        if (!alertsContainer) return;

        alertsContainer.replaceChildren();

        if (!alerts.length) {

            const message = document.createElement("p");
            message.textContent = "No suspicious activity detected.";

            alertsContainer.appendChild(message);
            return;
        }

        alerts.forEach(alert => {

            const card = document.createElement("div");
            card.className = "alert " + String(alert.severity).toLowerCase();

            const heading = document.createElement("strong");
            heading.textContent = alert.alert;

            card.appendChild(heading);

            function addParagraph(label, value) {

                const p = document.createElement("p");
                p.textContent = label + ": " + (value ?? "");
                card.appendChild(p);

            }

            addParagraph("Severity", alert.severity);
            addParagraph("IP Address", alert.ip);

            if (alert.username_count !== undefined) {
                addParagraph("Targeted Usernames", alert.usernames);
                addParagraph("Unique Usernames", alert.username_count);
            }

            addParagraph("Failed Attempts", alert.failed_attempts);
            addParagraph("Detection Window", alert.time_window);

            // MITRE ATT&CK Mapping
            addMitreInformation(card, alert);

            alertsContainer.appendChild(card);

        });
    }

    // Update Login Activity
    function updateLoginTable(logs) {

        if (!loginTableBody) return;

        loginTableBody.replaceChildren();

        logs.forEach(log => {

            const row = document.createElement("tr");

            row.appendChild(createCell(log.line));
            row.appendChild(createCell(log.timestamp));
            row.appendChild(createCell(log.event));
            row.appendChild(createCell(log.username));
            row.appendChild(createCell(log.ip));

            loginTableBody.appendChild(row);

        });

        filterLoginRows();
    }

    // Update IP Statistics
    function updateIPStats(stats) {

        if (!ipStatsBody) return;

        ipStatsBody.replaceChildren();

        Object.entries(stats).forEach(([ip, values]) => {

            const row = document.createElement("tr");

            row.appendChild(createCell(ip));
            row.appendChild(createCell(values.failed));
            row.appendChild(createCell(values.successful));

            ipStatsBody.appendChild(row);

        });
    }

    // Create safe MITRE reference link
    function createMitreLink(url) {

        const cell = document.createElement("td");

        if (
            typeof url === "string" &&
            url.startsWith("https://attack.mitre.org/techniques/")
        ) {

            const link = document.createElement("a");

            link.href = url;
            link.textContent = "View MITRE";
            link.target = "_blank";
            link.rel = "noopener noreferrer";

            cell.appendChild(link);

        } else {

            cell.textContent = "N/A";
        }

        return cell;
    }

    // Update Database History
    function updateDatabaseHistory(data) {

        if (databaseLoginCount) {
            databaseLoginCount.textContent = data.total_logins ?? 0;
        }

        if (databaseAlertCount) {
            databaseAlertCount.textContent = data.total_alerts ?? 0;
        }

        if (!databaseHistoryBody) return;

        databaseHistoryBody.replaceChildren();

        const history = data.alert_history || [];

        if (history.length === 0) {

            const row = document.createElement("tr");
            const cell = createCell("No database history available.");

            cell.colSpan = 11;
            row.appendChild(cell);

            databaseHistoryBody.appendChild(row);
            return;
        }

        history.forEach(alert => {

            const row = document.createElement("tr");

            row.appendChild(createCell(alert.id));
            row.appendChild(createCell(alert.ip_address));
            row.appendChild(createCell(alert.alert_type));
            row.appendChild(createCell(alert.severity));
            row.appendChild(createCell(alert.failed_attempts));
            row.appendChild(createCell(alert.time_window));

            // MITRE ATT&CK Database Fields
            row.appendChild(createCell(alert.mitre_id || "N/A"));
            row.appendChild(createCell(alert.mitre_name || "N/A"));
            row.appendChild(createCell(alert.mitre_tactic || "N/A"));
            row.appendChild(createMitreLink(alert.mitre_url));

            row.appendChild(createCell(alert.created_at));

            databaseHistoryBody.appendChild(row);

        });
    }

    // Live Monitoring
    async function refreshDashboard() {

        try {

            const response = await fetch("/api/monitor", {
                cache: "no-store"
            });

            if (!response.ok) {
                throw new Error("Monitoring API returned " + response.status);
            }

            const data = await response.json();

            if (data.error) {
                throw new Error(data.error);
            }

            // Update counters
            failedCount.textContent = data.failed_count;
            successCount.textContent = data.success_count;
            alertCount.textContent = data.alerts.length;

            // Update dashboard sections
            updateAlerts(data.alerts);
            updateLoginTable(data.logs);
            updateIPStats(data.ip_stats);

            // Update Database History
            updateDatabaseHistory(data);

            // Update chart
            if (loginChart) {

                loginChart.data.datasets[0].data = [
                    data.failed_count,
                    data.success_count
                ];

                loginChart.update();
            }

            monitorStatus.textContent =
                "Live Monitoring: Active | Updated: " +
                new Date().toLocaleTimeString();

        } catch (error) {

            console.error("Live Monitoring Error:", error);

            monitorStatus.textContent =
                "Live Monitoring: Connection Error";

        }
    }

    // Initial update and repeat every 5 seconds
    refreshDashboard();

    setInterval(refreshDashboard, 5000);

});
