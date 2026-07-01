/* DNS Sinkhole dashboard client: consumes Socket.IO 'query', 'alert', 'stats'. */
(function () {
  "use strict";

  const socket = io();
  const conn = document.getElementById("conn");
  const feed = document.getElementById("feed");
  const MAX_ROWS = 200;

  const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString("en-GB");

  socket.on("connect", () => {
    conn.classList.add("on");
    conn.innerHTML = '<span class="pulse"></span> live';
  });
  socket.on("disconnect", () => {
    conn.classList.remove("on");
    conn.innerHTML = '<span class="pulse"></span> disconnected';
  });

  // --- Disposition doughnut ---
  const donut = new Chart(document.getElementById("donut"), {
    type: "doughnut",
    data: {
      labels: ["Allowed", "Blocked", "Cached", "Errors"],
      datasets: [{
        data: [0, 0, 0, 0],
        backgroundColor: ["#4f8cff", "#ff5d6c", "#34d399", "#f5b544"],
        borderColor: "#0e131f",
        borderWidth: 2,
      }],
    },
    options: {
      cutout: "62%",
      plugins: { legend: { labels: { color: "#8593a8", boxWidth: 12, padding: 14 } } },
    },
  });

  // --- Live query feed ---
  socket.on("query", (q) => {
    const tr = document.createElement("tr");
    tr.className = "flash" + (q.action === "blocked" ? " row-blocked" : "");
    const ms = q.latency_ms != null ? q.latency_ms.toFixed(1) : "-";
    tr.innerHTML =
      `<td>${fmtTime(q.ts)}</td>` +
      `<td>${q.client}</td>` +
      `<td class="name" title="${q.qname}">${q.qname}</td>` +
      `<td>${q.qtype}</td>` +
      `<td><span class="badge ${q.action}">${q.action}</span></td>` +
      `<td>${ms}</td>`;
    feed.insertBefore(tr, feed.firstChild);
    while (feed.childElementCount > MAX_ROWS) feed.removeChild(feed.lastChild);
  });

  // --- Alerts ---
  const alerts = document.getElementById("alerts");
  socket.on("alert", (a) => {
    const empty = alerts.querySelector(".empty");
    if (empty) empty.remove();
    const li = document.createElement("li");
    li.innerHTML =
      `<div><span class="dom">${a.domain}</span> — ${a.kind}</div>` +
      `<div class="det">${a.detail} · ${a.client} · ${fmtTime(a.ts)}</div>`;
    alerts.insertBefore(li, alerts.firstChild);
    while (alerts.childElementCount > 50) alerts.removeChild(alerts.lastChild);
  });

  // --- Stats snapshot ---
  socket.on("stats", (s) => {
    document.getElementById("m-total").textContent = s.total;
    document.getElementById("m-blocked").textContent = s.blocked;
    document.getElementById("m-blockrate").textContent = (s.block_rate * 100).toFixed(1) + "%";
    document.getElementById("m-cached").textContent = s.cached;
    document.getElementById("m-alerts").textContent = s.alert_count;

    donut.data.datasets[0].data = [s.allowed, s.blocked, s.cached, s.errors];
    donut.update("none");

    const top = document.getElementById("top-blocked");
    top.innerHTML = "";
    (s.top_blocked || []).forEach((r) => {
      const li = document.createElement("li");
      li.innerHTML = `<span class="d" title="${r.key}">${r.key}</span><span class="c">${r.count}</span>`;
      top.appendChild(li);
    });
    if (!top.childElementCount) top.innerHTML = '<li class="d">No blocks yet.</li>';
  });
})();
