/* AgentGuard Console vanilla JS: dashboard auto-refresh & playground fetch */
(function () {
  "use strict";

  function verdictBadgeHtml(verdict) {
    if (verdict === "ALLOW") return '<span class="badge-allow">ALLOW</span>';
    if (verdict === "NEEDS_APPROVAL") return '<span class="badge-approval">NEEDS_APPROVAL</span>';
    return '<span class="badge-block">BLOCK</span>';
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Dashboard auto-refresh
  var statsRoot = document.getElementById("dashboard-stats");
  var refreshToggle = document.getElementById("auto-refresh-toggle");
  var refreshStatus = document.getElementById("refresh-status");

  if (statsRoot && refreshToggle) {
    var statsUrl = statsRoot.getAttribute("data-stats-url");
    var eventsUrl = statsRoot.getAttribute("data-events-url");

    var refreshDashboard = function () {
      if (!refreshToggle.checked) {
        if (refreshStatus) refreshStatus.textContent = "Paused";
        return;
      }
      Promise.all([
        fetch(statsUrl, { credentials: "same-origin" }).then(function (r) { return r.json(); }),
        fetch(eventsUrl + "?page_size=15", { credentials: "same-origin" }).then(function (r) { return r.json(); }),
      ])
        .then(function (results) {
          var stats = results[0];
          var evData = results[1];
          var elTotal = document.getElementById("stat-total");
          var elBlocked = document.getElementById("stat-blocked");
          var elPending = document.getElementById("stat-pending");
          var elRisk = document.getElementById("stat-avg-risk");
          if (elTotal) elTotal.textContent = stats.total;
          if (elBlocked) elBlocked.textContent = stats.blocked_count;
          if (elPending) elPending.textContent = stats.pending_approvals;
          if (elRisk) elRisk.textContent = stats.avg_risk;

          var tbody = document.getElementById("recent-events-body");
          if (tbody && Array.isArray(evData.results)) {
            if (evData.results.length === 0) {
              tbody.innerHTML = '<tr><td colspan="7" class="px-4 py-8 text-center text-sm text-slate-500">No audit events recorded yet.</td></tr>';
            } else {
              tbody.innerHTML = evData.results.map(function (ev) {
                var target = ev.tool_name || ev.source || "-";
                var ts = (ev.timestamp || "").replace("T", " ").slice(0, 19);
                return (
                  '<tr class="hover:bg-slate-800/40">' +
                  '<td class="px-4 py-3 text-xs text-slate-400 whitespace-nowrap"><a href="/events/' + ev.id + '/" class="text-sky-400 hover:underline no-underline">' + escapeHtml(ts) + "</a></td>" +
                  '<td class="px-4 py-3 text-xs text-slate-300">' + escapeHtml(ev.event_type) + "</td>" +
                  '<td class="px-4 py-3 text-xs font-mono text-slate-200">' + escapeHtml(target) + "</td>" +
                  '<td class="px-4 py-3">' + verdictBadgeHtml(ev.verdict) + "</td>" +
                  '<td class="px-4 py-3 text-xs font-semibold text-slate-200">' + ev.risk_score + "</td>" +
                  '<td class="px-4 py-3 text-xs text-slate-400">' + escapeHtml(ev.layer) + "</td>" +
                  '<td class="px-4 py-3 text-xs text-slate-300 max-w-md truncate">' + escapeHtml(ev.explanation) + "</td>" +
                  "</tr>"
                );
              }).join("");
            }
          }
          if (refreshStatus) refreshStatus.textContent = "Updated " + new Date().toLocaleTimeString();
        })
        .catch(function () {
          if (refreshStatus) refreshStatus.textContent = "Refresh error";
        });
    };

    refreshToggle.addEventListener("change", refreshDashboard);
    setInterval(refreshDashboard, 5000);
  }

  // Playground live scanner
  var pgRoot = document.getElementById("playground-root");
  if (pgRoot) {
    var inputApi = pgRoot.getAttribute("data-input-api");
    var toolApi = pgRoot.getAttribute("data-tool-api");
    var resultJson = document.getElementById("pg-result-json");
    var verdictBadge = document.getElementById("pg-verdict-badge");

    var showResult = function (data) {
      if (resultJson) resultJson.textContent = JSON.stringify(data, null, 2);
      if (verdictBadge && data && data.verdict) {
        verdictBadge.innerHTML = verdictBadgeHtml(data.verdict) + ' <span class="text-xs text-slate-400">risk ' + data.risk_score + "/100</span>";
      }
    };

    document.querySelectorAll(".preset-input").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var box = document.getElementById("pg-input-text");
        if (box) box.value = btn.getAttribute("data-text") || "";
      });
    });

    document.querySelectorAll(".preset-tool").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var sel = document.getElementById("pg-tool-name");
        var argsBox = document.getElementById("pg-tool-args");
        if (sel) sel.value = btn.getAttribute("data-tool") || "";
        if (argsBox) argsBox.value = btn.getAttribute("data-args") || "{}";
      });
    });

    var scanInputBtn = document.getElementById("pg-scan-input-btn");
    if (scanInputBtn) {
      scanInputBtn.addEventListener("click", function () {
        var text = (document.getElementById("pg-input-text") || {}).value || "";
        var source = (document.getElementById("pg-source") || {}).value || "web";
        var sessionId = (document.getElementById("pg-session") || {}).value || "playground-1";
        fetch(inputApi, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: text, source: source, session_id: sessionId }),
        })
          .then(function (r) { return r.json(); })
          .then(showResult)
          .catch(function (err) { showResult({ error: String(err) }); });
      });
    }

    var scanToolBtn = document.getElementById("pg-scan-tool-btn");
    if (scanToolBtn) {
      scanToolBtn.addEventListener("click", function () {
        var toolName = (document.getElementById("pg-tool-name") || {}).value || "";
        var rawArgs = (document.getElementById("pg-tool-args") || {}).value || "{}";
        var sessionId = (document.getElementById("pg-session") || {}).value || "playground-1";
        var parsedArgs;
        try {
          parsedArgs = JSON.parse(rawArgs);
        } catch (e) {
          showResult({ error: "Invalid JSON in tool arguments: " + e.message });
          return;
        }
        fetch(toolApi, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tool_name: toolName, args: parsedArgs, session_id: sessionId }),
        })
          .then(function (r) { return r.json(); })
          .then(showResult)
          .catch(function (err) { showResult({ error: String(err) }); });
      });
    }
  }
})();
