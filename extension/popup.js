const syncToggle = document.getElementById("syncToggle");
const logsEl = document.getElementById("logs");
const clearBtn = document.getElementById("clearBtn");

async function init() {
  const { pfSyncGateway = false, pfLogs = [] } = await chrome.storage.local.get(["pfSyncGateway", "pfLogs"]);
  syncToggle.checked = pfSyncGateway;
  renderLogs(pfLogs);
}

function renderLogs(logs) {
  if (!logs.length) {
    logsEl.innerHTML = `<div class="row" style="color:#8b949e;">No events yet.</div>`;
    return;
  }
  logsEl.innerHTML = logs.slice(0, 8).map((l) => `
    <div class="row">
      <span class="${l.action}">${l.action}</span> — ${l.findings}<br>
      <span style="color:#8b949e;">${l.sha256.slice(0, 12)}… · ${l.timestamp.slice(11, 19)}Z</span>
    </div>
  `).join("");
}

syncToggle.addEventListener("change", async () => {
  const enabled = syncToggle.checked;
  if (enabled) {
    const granted = await chrome.permissions.request({ origins: ["http://127.0.0.1:8080/*"] });
    if (!granted) {
      syncToggle.checked = false;
      return;
    }
  }
  await chrome.storage.local.set({ pfSyncGateway: enabled });
});

clearBtn.addEventListener("click", async () => {
  await chrome.storage.local.set({ pfLogs: [] });
  renderLogs([]);
});

init();
