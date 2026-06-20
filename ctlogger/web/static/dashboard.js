(function () {
  const feed = document.getElementById("live-feed");
  const status = document.getElementById("live-status");
  if (!feed || !status) return;

  const source = new EventSource("/api/live");

  source.onopen = function () {
    status.textContent = "Live";
  };

  source.onerror = function () {
    status.textContent = "Reconnecting";
  };

  source.onmessage = function (event) {
    const data = JSON.parse(event.data);
    if (feed.querySelector(".muted")) {
      feed.innerHTML = "";
    }

    const row = document.createElement("tr");
    row.innerHTML =
      "<td>" + escapeHtml(data.domain) + "</td>" +
      "<td>." + escapeHtml(data.tld) + "</td>" +
      "<td>" + escapeHtml(data.first_seen) + "</td>" +
      "<td>" + escapeHtml(data.issuer_ca || "—") + "</td>";
    feed.prepend(row);

    while (feed.children.length > 50) {
      feed.removeChild(feed.lastChild);
    }
  };

  function escapeHtml(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }
})();
