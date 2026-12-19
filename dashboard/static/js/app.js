(() => {
  const POLL_MS = window.POLL_INTERVAL_MS || 2000;

  let throughputChart = null;
  let protocolChart = null;

  function fmtBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function fmtBps(bps) {
    if (bps < 1000) return `${bps.toFixed(0)} bps`;
    if (bps < 1_000_000) return `${(bps / 1000).toFixed(1)} kbps`;
    return `${(bps / 1_000_000).toFixed(2)} Mbps`;
  }

  function fmtTime(ts) {
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
  }

  function sevBadgeClass(sev) {
    if (sev === "high") return "text-bg-danger";
    if (sev === "medium") return "text-bg-warning";
    return "text-bg-info";
  }

  function stateBadgeClass(st) {
    if (st === "ESTABLISHED") return "text-bg-success";
    if (st === "FAILED" || st === "RESET") return "text-bg-danger";
    if (st === "SYN_ACKED" || st === "NEW") return "text-bg-warning";
    if (st === "CLOSED") return "text-bg-secondary";
    return "text-bg-dark";
  }

  function initCharts() {
    const tCtx = document.getElementById("throughputChart").getContext("2d");
    throughputChart = new Chart(tCtx, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "Mbps",
            data: [],
            borderColor: "#0dcaf0",
            backgroundColor: "rgba(13, 202, 240, 0.15)",
            tension: 0.25,
            fill: true,
            yAxisID: "y",
          },
          {
            label: "Packets/s",
            data: [],
            borderColor: "#ffc107",
            tension: 0.25,
            fill: false,
            yAxisID: "y1",
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        scales: {
          y: { type: "linear", position: "left", beginAtZero: true, title: { display: true, text: "Mbps" } },
          y1: { type: "linear", position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: "pps" } },
        },
      },
    });

    const pCtx = document.getElementById("protocolChart").getContext("2d");
    protocolChart = new Chart(pCtx, {
      type: "doughnut",
      data: {
        labels: ["TCP", "UDP", "ICMP", "DNS", "HTTP", "other"],
        datasets: [
          {
            data: [0, 0, 0, 0, 0, 0],
            backgroundColor: ["#0d6efd", "#20c997", "#ffc107", "#6f42c1", "#0dcaf0", "#6c757d"],
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { position: "right" } },
      },
    });
  }

  async function refreshSummary() {
    const res = await fetch("/api/summary");
    if (!res.ok) return;
    const data = await res.json();

    document.getElementById("kpi-flows").textContent = `${data.active_flows} / ${data.total_flows}`;
    document.getElementById("kpi-packets").textContent = `${data.total_packets.toLocaleString()} pkts · ${fmtBytes(data.total_bytes)}`;
    document.getElementById("kpi-mbps").textContent = `${data.current_mbps.toFixed(2)} Mbps`;
    document.getElementById("kpi-pps").textContent = `${data.current_pps.toLocaleString()} packets/s`;
    document.getElementById("kpi-alerts").textContent = data.total_alerts;
    document.getElementById("kpi-loss").textContent = `${data.capture_loss_pct.toFixed(2)}% loss`;
    document.getElementById("kpi-resources").textContent = `CPU ${data.cpu_pct.toFixed(1)}% · RAM ${data.mem_mb.toFixed(1)} MB · Q-drop ${data.queue_dropped}`;

    const badge = document.getElementById("analyzer-status-badge");
    badge.textContent = data.analyzer_status;
    badge.className = "badge " + (data.analyzer_status === "RUNNING" ? "text-bg-success" : "text-bg-secondary");

    const pc = data.protocol_counts;
    protocolChart.data.datasets[0].data = [pc.TCP, pc.UDP, pc.ICMP, pc.DNS, pc.HTTP, pc.other];
    protocolChart.update();
  }

  async function refreshTimeseries() {
    const res = await fetch("/api/timeseries?seconds=120");
    if (!res.ok) return;
    const data = await res.json();

    throughputChart.data.labels = data.labels;
    throughputChart.data.datasets[0].data = data.mbps;
    throughputChart.data.datasets[1].data = data.packets_per_sec;
    throughputChart.update();
  }

  async function refreshFlows() {
    const proto = document.getElementById("filter-flow-proto").value;
    const res = await fetch(`/api/flows?limit=50&protocol=${encodeURIComponent(proto)}`);
    if (!res.ok) return;
    const data = await res.json();

    const tbody = document.getElementById("flows-tbody");
    if (!data.flows.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="text-center text-secondary py-3">No matching flows.</td></tr>';
      return;
    }

    tbody.innerHTML = data.flows
      .map((f) => {
        const stateBadge = f.tcp_state
          ? `<span class="badge ${stateBadgeClass(f.tcp_state)} ms-1">${f.tcp_state}</span>`
          : "";
        return `
          <tr>
            <td class="font-monospace small">${f.initiator_ip}:${f.initiator_port} &rarr; ${f.responder_ip}:${f.responder_port}</td>
            <td><span class="badge text-bg-dark">${f.protocol}</span>${stateBadge}</td>
            <td class="small">${f.fwd_packets}/${f.rev_packets}</td>
            <td class="small">${fmtBytes(f.total_bytes)}</td>
            <td class="small">${fmtBps(f.avg_rate_bps)}</td>
          </tr>
        `;
      })
      .join("");
  }

  async function refreshAlerts() {
    const rule = document.getElementById("filter-alert-rule").value;
    const sev = document.getElementById("filter-alert-sev").value;
    const res = await fetch(`/api/alerts?limit=50&rule=${encodeURIComponent(rule)}&severity=${encodeURIComponent(sev)}`);
    if (!res.ok) return;
    const data = await res.json();

    const tbody = document.getElementById("alerts-tbody");
    if (!data.alerts.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="text-center text-secondary py-3">No matching alerts.</td></tr>';
      return;
    }

    tbody.innerHTML = data.alerts
      .map((a) => `
        <tr>
          <td>
            <span class="badge text-bg-primary">${a.rule_id}</span>
            <span class="badge ${sevBadgeClass(a.severity)} ms-1">${a.severity}</span>
            <div class="small text-secondary mt-1">${fmtTime(a.trigger_pkt_ts)}</div>
          </td>
          <td class="font-monospace small">${a.src_ip} &rarr; ${a.dst_ip}</td>
          <td class="small">
            <div><strong>Obs:</strong> ${a.observed_value}</div>
            <div class="text-secondary"><strong>Thr:</strong> ${a.threshold_value}</div>
          </td>
          <td>
            <div class="btn-group btn-group-sm">
              <button class="btn btn-outline-info btn-inspect-alert" data-alert-id="${a.id}">Evidence (${a.evidence_count})</button>
              <a class="btn btn-outline-secondary" href="/api/alerts/${a.id}/export.pcap">.pcap</a>
            </div>
          </td>
        </tr>
      `)
      .join("");
  }

  async function openEvidenceModal(alertId) {
    const res = await fetch(`/api/alerts/${alertId}`);
    if (!res.ok) return;
    const data = await res.json();
    const a = data.alert;

    document.getElementById("ev-modal-title").textContent = `Alert #${a.id} — ${a.rule_id} (${a.severity.toUpperCase()})`;
    document.getElementById("ev-modal-subtitle").textContent = `${a.src_ip} -> ${a.dst_ip} at ${fmtTime(a.trigger_pkt_ts)}`;
    document.getElementById("ev-explanation").textContent = a.explanation;
    document.getElementById("ev-threshold").textContent = a.threshold_value;
    document.getElementById("ev-observed").textContent = a.observed_value;
    document.getElementById("ev-delay").textContent = `${a.processing_delay_ms.toFixed(2)} ms`;
    document.getElementById("ev-export-btn").href = `/api/alerts/${a.id}/export.pcap`;

    const tbody = document.getElementById("ev-packets-tbody");
    tbody.innerHTML = data.evidence
      .map((p) => `
        <tr>
          <td>${p.seq_idx + 1}</td>
          <td>${fmtTime(p.ts)}</td>
          <td>${p.src_ip}:${p.src_port}</td>
          <td>${p.dst_ip}:${p.dst_port}</td>
          <td>${p.protocol}</td>
          <td>${p.tcp_flags || "-"}</td>
          <td>${p.cap_len}/${p.wire_len}</td>
          <td class="hex-cell" title="${p.ascii_preview}">${p.hex_preview}</td>
        </tr>
      `)
      .join("");

    bootstrap.Modal.getOrCreateInstance(document.getElementById("evidenceModal")).show();
  }

  async function loadConfigForm() {
    const res = await fetch("/api/config");
    if (!res.ok) return;
    const data = await res.json();
    const r = data.rules;
    document.getElementById("cfg-r1-n").value = r.r1.n_flows;
    document.getElementById("cfg-r1-w").value = r.r1.window_sec;
    document.getElementById("cfg-r2-m").value = r.r2.m_syns;
    document.getElementById("cfg-r2-p").value = r.r2.p_ports;
    document.getElementById("cfg-r2-w").value = r.r2.window_sec;
    document.getElementById("cfg-r2-r").value = r.r2.fail_ratio;
    document.getElementById("cfg-r3-b").value = r.r3.b_kbps;
    document.getElementById("cfg-e1-k").value = r.e1.k_std;
    document.getElementById("cfg-e1-en").checked = Boolean(r.e1.enabled);
  }

  async function saveConfigForm(evt) {
    evt.preventDefault();
    const payload = {
      r1_n: Number(document.getElementById("cfg-r1-n").value),
      r1_window: Number(document.getElementById("cfg-r1-w").value),
      r2_m: Number(document.getElementById("cfg-r2-m").value),
      r2_p: Number(document.getElementById("cfg-r2-p").value),
      r2_window: Number(document.getElementById("cfg-r2-w").value),
      r2_ratio: Number(document.getElementById("cfg-r2-r").value),
      r3_b_kbps: Number(document.getElementById("cfg-r3-b").value),
      e1_k: Number(document.getElementById("cfg-e1-k").value),
      e1_enabled: document.getElementById("cfg-e1-en").checked,
    };
    const res = await fetch("/api/config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const out = await res.json();
    const fb = document.getElementById("config-feedback");
    fb.textContent = res.ok ? "Saved! Analyzer reloads within 1s." : `Error: ${out.error}`;
  }

  async function resetConfigForm() {
    const res = await fetch("/api/config/reset", { method: "POST" });
    if (res.ok) {
      await loadConfigForm();
      document.getElementById("config-feedback").textContent = "Reset to proposal defaults.";
    }
  }

  async function pollAll() {
    try {
      await Promise.all([refreshSummary(), refreshTimeseries(), refreshFlows(), refreshAlerts()]);
      document.getElementById("last-updated").textContent = `Updated ${new Date().toLocaleTimeString([], { hour12: false })}`;
    } catch (err) {
      console.error("Poll error:", err);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    initCharts();
    loadConfigForm();
    pollAll();
    setInterval(pollAll, POLL_MS);

    document.getElementById("config-form").addEventListener("submit", saveConfigForm);
    document.getElementById("btn-reset-cfg").addEventListener("click", resetConfigForm);
    document.getElementById("filter-flow-proto").addEventListener("change", refreshFlows);
    document.getElementById("filter-alert-rule").addEventListener("change", refreshAlerts);
    document.getElementById("filter-alert-sev").addEventListener("change", refreshAlerts);

    document.getElementById("alerts-tbody").addEventListener("click", (evt) => {
      const btn = evt.target.closest(".btn-inspect-alert");
      if (btn) {
        openEvidenceModal(btn.dataset.alertId);
      }
    });
  });
})();
