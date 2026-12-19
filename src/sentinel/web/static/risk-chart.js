"use strict";

(() => {
    const canvas = document.getElementById("risk-distribution-chart");
    const dataElement = document.getElementById("risk-distribution-data");

    if (!canvas || !dataElement || typeof Chart === "undefined") {
        return;
    }

    let distribution;

    try {
        distribution = JSON.parse(dataElement.textContent);
    } catch (error) {
        console.error("Unable to read risk distribution:", error);
        return;
    }

    const levels = ["low", "medium", "high", "critical"];
    const labels = ["Low", "Medium", "High", "Critical"];
    const colors = ["#42d6a4", "#e8bd59", "#f08a55", "#ed5d68"];
    const values = levels.map((level) => Number(distribution[level] || 0));

    const total = values.reduce((sum, value) => sum + value, 0);
    const emptyState = document.getElementById("risk-chart-empty");

    if (total === 0) {
        canvas.hidden = true;
        if (emptyState) {
            emptyState.hidden = false;
        }
        return;
    }

    new Chart(canvas, {
        type: "doughnut",
        data: {
            labels,
            datasets: [{
                data: values,
                backgroundColor: colors,
                borderColor: "#111923",
                borderWidth: 4,
                hoverOffset: 9,
                borderRadius: 4,
                spacing: 2,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "72%",
            animation: {
                duration: 850,
                easing: "easeOutQuart",
            },
            plugins: {
                legend: {
                    display: false,
                },
                tooltip: {
                    backgroundColor: "#172331",
                    titleColor: "#e8eef5",
                    bodyColor: "#a9b8c8",
                    borderColor: "#304153",
                    borderWidth: 1,
                    padding: 12,
                    displayColors: true,
                    callbacks: {
                        label(context) {
                            const value = context.raw;
                            const percentage = total
                                ? ((value / total) * 100).toFixed(1)
                                : "0.0";
                            return ` ${value} activities (${percentage}%)`;
                        },
                    },
                },
            },
        },
    });
})();
