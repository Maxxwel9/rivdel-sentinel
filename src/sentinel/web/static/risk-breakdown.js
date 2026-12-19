(() => {
    "use strict";

    const charts = [];

    const colors = {
        available: "#55d6a0",
        unknown: "#778394",
        unavailable: "#778394",
    };

    const labels = {
        suricata_severity: "Suricata severity",
        threat_intelligence: "Threat intelligence",
        zeek_behavior: "Zeek behavior",
        repeat_events: "Repeat events",
    };

    document.querySelectorAll("[data-risk-factor-data]").forEach((element) => {
        const container = element.closest(".factor-breakdown");
        const canvas = container?.querySelector("[data-risk-breakdown]");

        if (!canvas || typeof Chart === "undefined") {
            return;
        }

        let factors;

        try {
            factors = JSON.parse(element.textContent);
        } catch {
            return;
        }

        if (!Array.isArray(factors) || factors.length === 0) {
            return;
        }

        const sorted = [...factors].sort(
            (a, b) => (b.contribution ?? 0) - (a.contribution ?? 0),
        );

        const chart = new Chart(canvas, {
            type: "bar",
            data: {
                labels: sorted.map(
                    (factor) =>
                        labels[factor.factor] ??
                        String(factor.factor ?? "Unknown").replaceAll("_", " "),
                ),
                datasets: [
                    {
                        label: "Risk contribution",
                        data: sorted.map((factor) =>
                            factor.status === "available"
                                ? (factor.contribution ?? 0)
                                : 0,
                        ),
                        backgroundColor: sorted.map(
                            (factor) => colors[factor.status] ?? colors.unknown,
                        ),
                        borderRadius: 5,
                        borderSkipped: false,
                        barThickness: 15,
                    },
                ],
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                animation: {
                    duration: 450,
                },
                plugins: {
                    legend: {
                        display: false,
                    },
                    tooltip: {
                        callbacks: {
                            label(context) {
                                const factor = sorted[context.dataIndex];
                                const score =
                                    factor.score === null ||
                                    factor.score === undefined
                                        ? "no data"
                                        : factor.score;

                                return [
                                    `Contribution: ${Number(
                                        factor.contribution ?? 0,
                                    ).toFixed(2)}`,
                                    `Factor score: ${score}`,
                                    `Status: ${factor.status ?? "unknown"}`,
                                ];
                            },
                        },
                    },
                },
                scales: {
                    x: {
                        beginAtZero: true,
                        grid: {
                            color: "rgba(255,255,255,0.06)",
                        },
                        ticks: {
                            color: "#8995a5",
                            precision: 0,
                        },
                        title: {
                            display: true,
                            text: "Contribution to total risk score",
                            color: "#8995a5",
                        },
                    },
                    y: {
                        grid: {
                            display: false,
                        },
                        ticks: {
                            color: "#c5ced8",
                        },
                    },
                },
            },
        });

        charts.push(chart);
    });
})();
