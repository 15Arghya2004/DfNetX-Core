/**
 * DfNetX V10 Dashboard — Chart.js Visualization Module
 */

Chart.defaults.color = '#94a3b8';
Chart.defaults.font.family = 'Inter';

let severityChartInstance = null;

function updateSeverityChart(data) {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;

    const labels = ['Critical', 'High', 'Medium', 'Low', 'Info'];
    const colors = ['#ef4444', '#f97316', '#eab308', '#22c55e', '#3b82f6'];

    const counts = [
        data.critical || 0,
        data.high || 0,
        data.medium || 0,
        data.low || 0,
        data.info || 0
    ];

    if (severityChartInstance) {
        severityChartInstance.data.datasets[0].data = counts;
        severityChartInstance.update();
    } else {
        severityChartInstance = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: counts,
                    backgroundColor: colors,
                    borderWidth: 0,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'right' }
                },
                cutout: '70%'
            }
        });
    }
}

let mitreChartInstance = null;

function updateMitreChart(data) {
    const ctx = document.getElementById('mitreChart');
    if (!ctx) return;

    const items = Array.isArray(data) ? data.filter(Boolean) : [];
    const chartItems = items.slice(0, 10);
    const labels = chartItems.map(d => d.technique_id || d.technique || d.name || 'Unknown');
    const counts = chartItems.map(d => Number(d.count) || 0);

    if (mitreChartInstance) {
        mitreChartInstance.data.labels = labels;
        mitreChartInstance.data.datasets[0].data = counts;
        mitreChartInstance.update();
    } else {
        mitreChartInstance = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Alert Hits',
                    data: counts,
                    backgroundColor: '#0ea5e9',
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                indexAxis: 'y',
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: '#334155' } },
                    y: { grid: { display: false } }
                }
            }
        });
    }
}
