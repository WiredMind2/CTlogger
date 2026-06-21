(function () {
  const feed = document.getElementById("live-feed");
  const liveStatus = document.getElementById("live-status");
  const backfillStatus = document.getElementById("backfill-status");
  const ctlogsActive = document.getElementById("ctlogs-active");
  const ctlogsProgressList = document.getElementById("ctlogs-progress-list");
  const statTotal = document.getElementById("stat-total");
  const statToday = document.getElementById("stat-today");

  if (!feed || !liveStatus) return;

  const source = new EventSource("/api/live");

  source.onopen = function () {
    liveStatus.textContent = "Live";
  };

  source.onerror = function () {
    liveStatus.textContent = "Reconnecting";
  };

  source.onmessage = function (event) {
    const data = JSON.parse(event.data);
    if (data.type === "domain") {
      appendDomainRow(data);
      return;
    }
    if (data.type === "stats") {
      updateStats(data);
      return;
    }
    if (data.type === "backfill") {
      renderBackfillStatus(data);
      renderBackfillProgress([data]);
    }
  };

  function appendDomainRow(data) {
    if (feed.querySelector(".muted")) {
      feed.innerHTML = "";
    }

    const row = document.createElement("tr");
    row.innerHTML =
      "<td>" + escapeHtml(data.domain) + "</td>" +
      "<td>." + escapeHtml(data.tld) + "</td>" +
      "<td><span class=\"badge badge-source\">" + escapeHtml(data.source) + "</span></td>" +
      "<td>" + escapeHtml(data.first_seen) + "</td>" +
      "<td>" + escapeHtml(data.issuer_ca || "—") + "</td>";
    feed.prepend(row);

    while (feed.children.length > 50) {
      feed.removeChild(feed.lastChild);
    }
  }

  function updateStats(data) {
    if (statTotal) statTotal.textContent = data.total;
    if (statToday) statToday.textContent = data.today;
    document.querySelectorAll("[data-stat-tld]").forEach(function (el) {
      const tld = el.getAttribute("data-stat-tld");
      if (tld && data.by_tld && data.by_tld[tld] !== undefined) {
        el.textContent = data.by_tld[tld];
      }
    });
  }

  function renderBackfillStatus(activeRow) {
    if (!backfillStatus || !ctlogsActive) return;

    if (activeRow && activeRow.status === "running") {
      backfillStatus.textContent = "Running";
      backfillStatus.className = "badge badge-running";
      const scanned = Math.max(activeRow.scan_span - activeRow.lowest_index, 0);
      const pct = activeRow.scan_span
        ? Math.min(100, Math.round((scanned / activeRow.scan_span) * 100))
        : 0;
      ctlogsActive.innerHTML =
        "<strong>" + escapeHtml(activeRow.log_description) + "</strong>" +
        " — log " + activeRow.log_index + "/" + activeRow.log_count +
        ", " + formatNumber(activeRow.entries_processed) + " entries scanned, " +
        formatNumber(activeRow.domains_found) + " domains found" +
        " <span class=\"muted\">(" + pct + "% of current log window)</span>";
      return;
    }

    backfillStatus.textContent = activeRow ? activeRow.status : "Idle";
    backfillStatus.className = "badge badge-" + (activeRow ? activeRow.status : "completed");
    ctlogsActive.textContent = activeRow
      ? "Last update: " + escapeHtml(activeRow.log_description)
      : "No CT log crawl in progress.";
  }

  function renderBackfillProgress(rows) {
    if (!ctlogsProgressList) return;

    const running = rows.find(function (row) { return row.status === "running"; });
    if (running) {
      renderBackfillStatus(running);
    }

    const sorted = rows.slice().sort(function (a, b) {
      const rank = { running: 0, failed: 1, completed: 2 };
      return (rank[a.status] || 9) - (rank[b.status] || 9);
    });

    ctlogsProgressList.innerHTML = sorted.slice(0, 12).map(function (row) {
      const label = row.log_description || row.log_url || row.log_id;
      const scanned = row.tree_size > 0
        ? Math.max(row.tree_size - row.lowest_index, 0)
        : row.entries_processed;
      const pct = row.tree_size > 0
        ? Math.min(100, Math.round((scanned / row.tree_size) * 100))
        : 0;
      return (
        "<article class=\"progress-card\">" +
          "<div class=\"progress-head\">" +
            "<strong>" + escapeHtml(label) + "</strong>" +
            "<span class=\"badge badge-" + escapeHtml(row.status) + "\">" + escapeHtml(row.status) + "</span>" +
          "</div>" +
          "<div class=\"progress-bar\"><span style=\"width:" + pct + "%\"></span></div>" +
          "<div class=\"progress-meta muted\">" +
            formatNumber(row.entries_processed) + " entries · index " + formatNumber(row.lowest_index) +
          "</div>" +
        "</article>"
      );
    }).join("");
  }

  async function pollBackfillStatus() {
    try {
      const response = await fetch("/api/backfill/status");
      if (!response.ok) return;
      const status = await response.json();
      updateStats(status.stats);
      const running = status.ctlogs.find(function (row) { return row.status === "running"; });
      if (running) {
        renderBackfillStatus({
          source: "ctlogs",
          log_description: running.log_description || running.log_url,
          log_index: status.ctlogs.indexOf(running) + 1,
          log_count: status.ctlogs.length,
          entries_processed: running.entries_processed,
          lowest_index: running.lowest_index,
          tree_size: running.tree_size,
          scan_span: running.tree_size,
          domains_found: status.stats.total,
          status: running.status,
        });
      } else if (status.active) {
        backfillStatus.textContent = "Running";
        backfillStatus.className = "badge badge-running";
      } else {
        backfillStatus.textContent = "Idle";
        backfillStatus.className = "badge badge-completed";
      }
      renderBackfillProgress(status.ctlogs);
      if (status.controls) {
        renderControls(status.controls);
      }
    } catch (_err) {
      // Ignore polling errors; SSE may still be connected.
    }
  }

  function formatNumber(value) {
    return Number(value || 0).toLocaleString();
  }

  function escapeHtml(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  pollBackfillStatus();
  setInterval(pollBackfillStatus, 3000);

  initControls();
})();

function initControls() {
  const monitorStart = document.getElementById("monitor-start");
  const monitorStop = document.getElementById("monitor-stop");
  const backfillStart = document.getElementById("backfill-start");
  const backfillStop = document.getElementById("backfill-stop");
  const backfillSource = document.getElementById("backfill-source");
  const tldToggles = document.getElementById("tld-toggles");
  const toggleWildcards = document.getElementById("toggle-wildcards");
  const toggleDnsFilter = document.getElementById("toggle-dns-filter");

  if (monitorStart) {
    monitorStart.addEventListener("click", function () {
      postControl("/api/controls/monitor/start");
    });
  }
  if (monitorStop) {
    monitorStop.addEventListener("click", function () {
      postControl("/api/controls/monitor/stop");
    });
  }
  if (backfillStart) {
    backfillStart.addEventListener("click", function () {
      const source = backfillSource ? backfillSource.value : null;
      postControl("/api/controls/backfill/start", { source: source });
    });
  }
  if (backfillStop) {
    backfillStop.addEventListener("click", function () {
      postControl("/api/controls/backfill/stop");
    });
  }
  if (backfillSource) {
    backfillSource.addEventListener("change", function () {
      patchControl("/api/controls/settings", { backfill_source: backfillSource.value });
    });
  }
  if (tldToggles) {
    tldToggles.addEventListener("click", function (event) {
      const button = event.target.closest("[data-tld]");
      if (!button) return;
      const tld = button.getAttribute("data-tld");
      const enabled = !button.classList.contains("is-on");
      patchControl("/api/controls/tlds/" + encodeURIComponent(tld), { enabled: enabled })
        .then(function (state) {
          renderControls(state);
        })
        .catch(function () {
          // Re-sync on failure.
          refreshControls();
        });
    });
  }
  if (toggleWildcards) {
    toggleWildcards.addEventListener("click", function () {
      const enabled = !toggleWildcards.classList.contains("is-on");
      patchControl("/api/controls/settings", { exclude_wildcards: enabled })
        .then(renderControls)
        .catch(refreshControls);
    });
  }
  if (toggleDnsFilter) {
    toggleDnsFilter.addEventListener("click", function () {
      const enabled = !toggleDnsFilter.classList.contains("is-on");
      patchControl("/api/controls/settings", { dns_filter_enabled: enabled })
        .then(renderControls)
        .catch(refreshControls);
    });
  }

  refreshControls();
  setInterval(refreshControls, 5000);
}

async function postControl(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  if (!response.ok) {
    const detail = await readErrorDetail(response);
    window.alert(detail || "Request failed");
    await refreshControls();
    return null;
  }
  const state = await response.json();
  renderControls(state);
  return state;
}

async function patchControl(url, body) {
  const response = await fetch(url, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const detail = await readErrorDetail(response);
    window.alert(detail || "Request failed");
    await refreshControls();
    return null;
  }
  const state = await response.json();
  renderControls(state);
  return state;
}

async function refreshControls() {
  try {
    const response = await fetch("/api/controls");
    if (!response.ok) return;
    renderControls(await response.json());
  } catch (_err) {
    // Ignore polling errors.
  }
}

function renderControls(state) {
  if (!state) return;

  const monitorStatus = document.getElementById("monitor-status");
  const runnerStatus = document.getElementById("runner-status");
  const backfillSource = document.getElementById("backfill-source");
  const monitorStart = document.getElementById("monitor-start");
  const monitorStop = document.getElementById("monitor-stop");
  const backfillStart = document.getElementById("backfill-start");
  const backfillStop = document.getElementById("backfill-stop");
  const toggleWildcards = document.getElementById("toggle-wildcards");
  const toggleDnsFilter = document.getElementById("toggle-dns-filter");

  setServiceBadge(monitorStatus, state.monitor_running, "Running", "Stopped");
  setServiceBadge(runnerStatus, state.backfill_running, "Running", "Stopped");

  if (monitorStart) monitorStart.disabled = !!state.monitor_running;
  if (monitorStop) monitorStop.disabled = !state.monitor_running;
  if (backfillStart) backfillStart.disabled = !!state.backfill_running;
  if (backfillStop) backfillStop.disabled = !state.backfill_running;

  if (backfillSource && state.backfill_source) {
    backfillSource.value = state.backfill_source;
  }

  document.querySelectorAll("#tld-toggles [data-tld]").forEach(function (button) {
    const tld = button.getAttribute("data-tld");
    const enabled = state.enabled_tlds && state.enabled_tlds.indexOf(tld) !== -1;
    button.classList.toggle("is-on", enabled);
    button.setAttribute("aria-pressed", enabled ? "true" : "false");
  });

  setToggleButton(toggleWildcards, !!state.exclude_wildcards);
  setToggleButton(toggleDnsFilter, !!state.dns_filter_enabled);
}

function setServiceBadge(element, running, runningLabel, stoppedLabel) {
  if (!element) return;
  element.textContent = running ? runningLabel : stoppedLabel;
  element.className = "badge " + (running ? "badge-running" : "badge-stopped");
}

function setToggleButton(button, enabled) {
  if (!button) return;
  button.classList.toggle("is-on", enabled);
  button.setAttribute("aria-pressed", enabled ? "true" : "false");
}

async function readErrorDetail(response) {
  try {
    const data = await response.json();
    if (data && data.detail) {
      return typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    }
  } catch (_err) {
    // Ignore JSON parse errors.
  }
  return "";
}
