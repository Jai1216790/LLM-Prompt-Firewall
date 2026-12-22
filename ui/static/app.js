let eventsCache = [];
let selectedId = null;

function startClock() {
  const el = document.getElementById("liveClock");
  const tick = () => (el.textContent = new Date().toTimeString().slice(0, 8));
  tick();
  setInterval(tick, 1000);
}

function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderStream() {
  const list = document.getElementById("eventList");
  if (!eventsCache.length) {
    list.innerHTML = `<div class="stream-empty">No events yet. Send a prompt or fire a webhook payload.</div>`;
    return;
  }
  list.innerHTML = eventsCache.map((ev) => `
    <div class="stream-item ${ev.id === selectedId ? "active" : ""}" onclick="selectEvent(${ev.id})">
      <div class="stream-top">
        <span class="stream-src mono">#${ev.id} · ${escapeHtml(ev.source)}</span>
        <span class="verdict-pill verdict-${ev.verdict}">${ev.verdict}</span>
      </div>
      <div class="stream-msg">${escapeHtml(ev.raw_prompt)}</div>
    </div>
  `).join("");
}

function renderChat() {
  const feed = document.getElementById("chatFeed");
  if (!eventsCache.length) return;
  const ordered = [...eventsCache].reverse();
  feed.innerHTML = ordered.map((ev) => `
    <div class="msg-pair" onclick="selectEvent(${ev.id})">
      <div class="bubble bubble-in">
        <div class="bubble-meta mono">
          <span>${escapeHtml(ev.source)}</span>
          <span>·</span>
          <span>#${ev.id}</span>
        </div>
        <div>${escapeHtml(ev.raw_prompt)}</div>
      </div>
      <div class="bubble bubble-out ${ev.verdict === "BLOCK" ? "is-block" : ""}">
        <div class="bubble-meta mono">
          <span class="verdict-pill verdict-${ev.verdict}">${ev.verdict}</span>
          <span>${escapeHtml(ev.category)}</span>
          <span>· ${ev.final_score}/100</span>
        </div>
        <div>${escapeHtml(ev.response_text)}</div>
      </div>
    </div>
  `).join("");
  feed.scrollTop = feed.scrollHeight;
}

function selectEvent(id) {
  const ev = eventsCache.find((e) => e.id === id);
  if (!ev) return;
  selectedId = id;
  renderStream();

  const badge = document.getElementById("xrayVerdict");
  badge.textContent = ev.verdict;
  badge.className = `verdict-pill verdict-${ev.verdict}`;

  document.getElementById("xrayScore").textContent = ev.final_score;
  document.getElementById("xrayCategory").textContent = ev.category;
  document.getElementById("xrayReason").textContent = ev.reason;

  const arc = document.getElementById("gaugeArc");
  arc.style.strokeDashoffset = 157 - (157 * Math.min(100, Math.max(0, ev.final_score))) / 100;
  arc.style.stroke = ev.verdict === "BLOCK" ? "#EF4444" : ev.verdict === "FLAG" ? "#F59E0B" : "#10B981";

  const hasSan = (ev.sanitizer_flags || []).length > 0;
  document.getElementById("l0Val").textContent = hasSan ? "WARN" : "PASS";
  document.getElementById("l1Val").textContent = `${ev.rule_score}/100`;
  document.getElementById("l2Val").textContent = `${ev.judge_score}/100`;
  document.getElementById("l3Val").textContent = ev.canary_leaked ? "LEAK" : ev.verdict === "BLOCK" ? "BLOCK" : "PASS";

  const lines = [];
  (ev.sanitizer_flags || []).forEach((f) => lines.push(`<div style="color:#2DD4BF">• [L0] ${escapeHtml(f)}</div>`));
  (ev.rule_matches || []).forEach((m) => lines.push(`<div style="color:#FCD34D">• [${escapeHtml(m.category)} +${m.weight}] ${escapeHtml(m.matched)}</div>`));
  (ev.output_findings || []).forEach((f) => lines.push(`<div style="color:#D8B4FE">• [L3] ${escapeHtml(f)}</div>`));
  document.getElementById("xrayFindings").innerHTML = lines.length ? lines.join("") : "No anomalies detected.";
}

async function loadTelemetry() {
  const [mRes, eRes] = await Promise.all([fetch("/api/metrics"), fetch("/api/events?limit=50")]);
  const m = await mRes.json();
  const eData = await eRes.json();

  document.getElementById("mTotal").textContent = m.total;
  document.getElementById("mBlocked").textContent = m.blocked;
  document.getElementById("mFlagged").textContent = m.flagged;
  document.getElementById("mAllowed").textContent = m.allowed;
  document.getElementById("mCanary").textContent = m.canary_leaks;

  const changed = eData.events.length !== eventsCache.length || (eData.events[0]?.id !== eventsCache[0]?.id);
  eventsCache = eData.events;
  if (changed) {
    renderStream();
    renderChat();
    if (!selectedId && eventsCache.length) selectEvent(eventsCache[0].id);
  }
}

async function handleSend(e) {
  e.preventDefault();
  const input = document.getElementById("manualPrompt");
  const prompt = input.value.trim();
  if (!prompt) return;

  const btn = document.getElementById("sendBtn");
  const status = document.getElementById("inspectStatus");
  btn.disabled = true;
  status.textContent = "Inspecting through L0–L3...";

  try {
    const res = await fetch("/api/inspect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt, source: "gateway:ui" }),
    });
    const ev = await res.json();
    input.value = "";
    await loadTelemetry();
    selectEvent(ev.id);
    status.textContent = `Logged #${ev.id} (${ev.verdict})`;
  } catch {
    status.textContent = "Request failed.";
  } finally {
    btn.disabled = false;
  }
}

document.getElementById("manualPrompt").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    handleSend(e);
  }
});

async function clearLogs() {
  await fetch("/api/events", { method: "DELETE" });
  eventsCache = [];
  selectedId = null;
  document.getElementById("chatFeed").innerHTML = `<div class="welcome-card"><h2>Logs cleared</h2><p>Send a prompt or push a webhook payload to start a fresh trace.</p></div>`;
  loadTelemetry();
  renderStream();
}

async function loadPolicy() {
  const res = await fetch("/api/policy");
  const p = await res.json();
  document.getElementById("pBlock").value = p.block_threshold;
  document.getElementById("pFlag").value = p.flag_threshold;
  document.getElementById("pJudge").checked = p.ai_judge_enabled;
}

async function savePolicy() {
  const body = {
    block_threshold: parseInt(document.getElementById("pBlock").value, 10),
    flag_threshold: parseInt(document.getElementById("pFlag").value, 10),
    ai_judge_enabled: document.getElementById("pJudge").checked,
  };
  await fetch("/api/policy", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const msg = document.getElementById("policyStatus");
  msg.textContent = "Saved.";
  setTimeout(() => (msg.textContent = ""), 1800);
}

startClock();
loadPolicy();
loadTelemetry();
setInterval(loadTelemetry, 2500); // Live webhook updates
lucide.createIcons();