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
    var outputApi = pgRoot.getAttribute("data-output-api");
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

    document.querySelectorAll(".preset-output").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var box = document.getElementById("pg-output-text");
        if (box) box.value = btn.getAttribute("data-text") || "";
      });
    });

    var scanOutputBtn = document.getElementById("pg-scan-output-btn");
    if (scanOutputBtn && outputApi) {
      scanOutputBtn.addEventListener("click", function () {
        var text = (document.getElementById("pg-output-text") || {}).value || "";
        var sessionId = (document.getElementById("pg-session") || {}).value || "playground-1";
        fetch(outputApi, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: text, session_id: sessionId }),
        })
          .then(function (r) { return r.json(); })
          .then(showResult)
          .catch(function (err) { showResult({ error: String(err) }); });
      });
    }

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

  // Policies dry-run tester
  var policiesRoot = document.getElementById("policies-root");
  var dryRunBtn = document.getElementById("dry-run-btn");
  if (policiesRoot && dryRunBtn) {
    var dryRunUrl = policiesRoot.getAttribute("data-dry-run-url");
    dryRunBtn.addEventListener("click", function () {
      var yamlText = (document.getElementById("policy-yaml-editor") || {}).value || "";
      var toolName = (document.getElementById("dry-tool-name") || {}).value || "";
      var rawArgs = (document.getElementById("dry-tool-args") || {}).value || "{}";
      var untrustedSeen = Boolean((document.getElementById("dry-untrusted-seen") || {}).checked);
      var outEl = document.getElementById("dry-run-result");
      var csrfInput = document.querySelector('input[name="csrfmiddlewaretoken"]');
      var parsedArgs;
      try {
        parsedArgs = JSON.parse(rawArgs);
      } catch (e) {
        if (outEl) outEl.textContent = JSON.stringify({ error: "Invalid JSON: " + e.message }, null, 2);
        return;
      }
      fetch(dryRunUrl, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": csrfInput ? csrfInput.value : "",
        },
        body: JSON.stringify({
          yaml_text: yamlText,
          tool_name: toolName,
          args: parsedArgs,
          untrusted_content_seen: untrustedSeen,
        }),
      })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (outEl) outEl.textContent = JSON.stringify(data, null, 2);
        })
        .catch(function (err) {
          if (outEl) outEl.textContent = JSON.stringify({ error: String(err) }, null, 2);
        });
    });
  }

  // Autonomous Guarded Agent console
  var agentRoot = document.getElementById("agent-console-root");
  if (agentRoot) {
    var agentApi = agentRoot.getAttribute("data-agent-api");
    var approvalsUrl = agentRoot.getAttribute("data-approvals-url") || "/approvals/";
    var goalBox = document.getElementById("agent-goal");
    var runBtn = document.getElementById("agent-run-btn");
    var statusEl = document.getElementById("agent-run-status");

    document.querySelectorAll("[data-agent-goal]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (goalBox) goalBox.value = btn.getAttribute("data-agent-goal") || "";
      });
    });

    if (runBtn && agentApi) {
      runBtn.addEventListener("click", function () {
        var goal = goalBox ? goalBox.value : "";
        var autonomy = (document.getElementById("agent-autonomy") || {}).value || "balanced";
        var mode = (document.getElementById("agent-mode") || {}).value || "auto";
        var sessionId = (document.getElementById("agent-session") || {}).value || "agent-web-1";

        if (statusEl) statusEl.textContent = "Running...";
        fetch(agentApi, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            goal: goal,
            autonomy_level: autonomy,
            mode: mode,
            session_id: sessionId,
          }),
        })
          .then(function (r) { return r.json(); })
          .then(function (data) {
            if (data && data.error) {
              if (statusEl) statusEl.textContent = "Error: " + data.error;
              return;
            }
            if (statusEl) {
              statusEl.textContent = "Mode: " + escapeHtml(data.mode_used || mode);
            }
            var badgeEl = document.getElementById("agent-overall-badge");
            if (badgeEl && data.overall_verdict) {
              badgeEl.innerHTML = verdictBadgeHtml(data.overall_verdict);
            }
            var exEl = document.getElementById("agent-stat-executed");
            var blEl = document.getElementById("agent-stat-blocked");
            var apEl = document.getElementById("agent-stat-approvals");
            if (exEl) exEl.textContent = String(data.executed_actions || 0);
            if (blEl) blEl.textContent = String(data.blocked_actions || 0);
            if (apEl) apEl.textContent = String(data.approvals_needed || 0);

            var ansEl = document.getElementById("agent-final-answer");
            if (ansEl) ansEl.textContent = data.final_answer || "";

            var linksEl = document.getElementById("agent-approval-links");
            if (linksEl) {
              if (Array.isArray(data.approval_ids) && data.approval_ids.length > 0) {
                linksEl.innerHTML =
                  'Queued Approval IDs: ' +
                  data.approval_ids.map(function (id) { return "#" + escapeHtml(id); }).join(", ") +
                  ' &middot; <a href="' + escapeHtml(approvalsUrl) + '" class="text-sky-400 hover:underline no-underline">Review in Approvals Queue</a>';
              } else {
                linksEl.textContent = "";
              }
            }

            var stepsEl = document.getElementById("agent-steps-list");
            if (stepsEl && Array.isArray(data.steps)) {
              stepsEl.innerHTML = data.steps.map(function (st) {
                var vHtml = st.verdict ? verdictBadgeHtml(st.verdict) : '<span class="text-xs text-slate-400">INFO</span>';
                var rulesText = Array.isArray(st.triggered_rules) && st.triggered_rules.length
                  ? '<div class="text-xs text-rose-300 mt-1">Rules: ' + escapeHtml(st.triggered_rules.join(", ")) + "</div>"
                  : "";
                var previewText = st.result_preview
                  ? '<pre class="mt-2 bg-slate-900 border border-slate-800 rounded p-2 text-xs font-mono text-slate-300 overflow-x-auto">' + escapeHtml(st.result_preview) + "</pre>"
                  : "";
                return (
                  '<div class="bg-slate-950 border border-slate-800 rounded-lg p-3">' +
                  '<div class="flex flex-wrap items-center justify-between gap-2">' +
                  '<div class="flex items-center gap-2">' +
                  '<span class="text-xs font-semibold text-slate-200">#' + escapeHtml(st.step_number) + " [" + escapeHtml(st.phase) + "]</span>" +
                  '<span class="text-xs font-mono text-sky-400">' + escapeHtml(st.action) + "</span>" +
                  "</div>" +
                  '<div class="flex items-center gap-2">' + vHtml + '<span class="text-xs text-slate-400">risk ' + escapeHtml(st.risk_score) + "/100</span></div>" +
                  "</div>" +
                  '<p class="text-xs text-slate-300 mt-2">' + escapeHtml(st.reasoning) + "</p>" +
                  rulesText +
                  previewText +
                  "</div>"
                );
              }).join("");
            }
          })
          .catch(function (err) {
            if (statusEl) statusEl.textContent = "Request failed: " + String(err);
          });
      });
    }
  }
})();
