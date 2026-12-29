"use strict";

const ASSET_VERSION = "58";

const COLUMNS = [
  { key: "ip_port", label: "IP / PORT", width: 170 },
  { key: "motd", label: "MOTD", width: 260 },
  { key: "players", label: "PLAYERS", width: 90 },
  { key: "version", label: "VERSION", width: 120 },
  { key: "cracked", label: "CRACKED", width: 75 },
  { key: "whitelist", label: "WHITELIST", width: 180 },
  { key: "online_names", label: "ONLINE NAMES", width: 200 },
  { key: "seen_names", label: "SEEN NAMES", width: 200 },
  { key: "first_seen", label: "FIRST SEEN", width: 165 },
  { key: "last_seen", label: "LAST SEEN", width: 165 },
  { key: "times_seen", label: "TIMES SEEN", width: 90 },
  { key: "status", label: "STATUS", width: 80 },
];

const COLUMN_KEYS = COLUMNS.map((column) => column.key);
let showOffline = false;

function visibleColumns() {
  // When offline servers are hidden, the STATUS column is redundant.
  return showOffline
    ? COLUMNS
    : COLUMNS.filter((column) => column.key !== "status");
}
const ROW_HEIGHT = 22;
const SEARCH_DELAY = 300;
const DEFAULT_HISTORY_WINDOW = 48 * 3600;

const HELP = `Select a row to see its full record.

SEARCH
anarchy
  anywhere in ip, motd, version,
  whitelist and player names
motd:"anarchy server"
  field contains text
version="26.4"
  field is exactly this
ip:1.2.3.
  IP / port prefix
version~1.21   cracked=yes
status:offline
  last scan failed to connect
players>=10    max<100
seen<7d        first>30d
  time windows use s/m/h/d/w
names:Notch
  player seen on the server
-motd:test
  exclude a term
times>3 players:0
  terms combine with AND`;

const searchInput = document.getElementById("search");
const copyBtn = document.getElementById("copyBtn");
const refreshBtn = document.getElementById("refreshBtn");
const statusEl = document.getElementById("status");
const dbProgress = document.getElementById("dbProgress");
const gridScroll = document.getElementById("gridScroll");
const grid = document.getElementById("grid");
const headerRow = document.getElementById("headerRow");
const showOfflineEl = document.getElementById("showOffline");
const bodyEl = document.getElementById("body");
const rowsEl = document.getElementById("rows");
const detailEl = document.getElementById("detail");
const detailPane = document.querySelector(".detailPane");
const historyEl = document.getElementById("history");
const serverTitle = document.getElementById("serverTitle");
const playerTitle = document.getElementById("playerTitle");
const serverChart = document.getElementById("serverChart");
const playerChart = document.getElementById("playerChart");
const historyEmpty = document.getElementById("historyEmpty");
const historyTip = document.getElementById("historyTip");
const resetZoomBtn = document.getElementById("resetZoomBtn");
const tableView = document.getElementById("tableView");
const dailyView = document.getElementById("dailyView");
const tableViewTab = document.getElementById("tableViewTab");
const dailyViewTab = document.getElementById("dailyViewTab");
const onlineViewTab = document.getElementById("onlineViewTab");
const dailyChart = document.getElementById("dailyChart");
const dailyTip = document.getElementById("dailyTip");
const dailyEmpty = document.getElementById("dailyEmpty");
const dailyTitle = document.getElementById("dailyTitle");
const dailyModeSelect = document.getElementById("dailyMode");
const onlineView = document.getElementById("onlineView");
const onlineChart = document.getElementById("onlineChart");
const onlineTip = document.getElementById("onlineTip");
const onlineEmpty = document.getElementById("onlineEmpty");
const onlineTitle = document.getElementById("onlineTitle");
const onlineResetZoom = document.getElementById("onlineResetZoom");
const versionsView = document.getElementById("versionsView");
const versionsViewTab = document.getElementById("versionsViewTab");
const versionsGraphTab = document.getElementById("versionsGraphTab");
const versionsPieTab = document.getElementById("versionsPieTab");
const versionHistoryPanel = document.getElementById("versionHistoryPanel");
const versionPiePanel = document.getElementById("versionPiePanel");
const versionHistoryChart = document.getElementById("versionHistoryChart");
const versionHistoryTip = document.getElementById("versionHistoryTip");
const versionHistoryEmpty = document.getElementById("versionHistoryEmpty");
const versionHistoryReset = document.getElementById("versionHistoryReset");
const versionHistoryLegend = document.getElementById("versionHistoryLegend");
const versionChart = document.getElementById("versionChart");
const versionOtherChart = document.getElementById("versionOtherChart");
const versionTip = document.getElementById("versionTip");
const versionEmpty = document.getElementById("versionEmpty");
const versionsTitle = document.getElementById("versionsTitle");
const versionDetails = document.getElementById("versionDetails");
const versionDetailsTitle = document.getElementById("versionDetailsTitle");
const versionDetailsList = document.getElementById("versionDetailsList");
const versionDetailsClose = document.getElementById("versionDetailsClose");
const offlineToggle = showOfflineEl ? showOfflineEl.closest(".toggle") : null;

const CHART_COLORS = [
  "#6fa8dc", "#93c47d", "#e6b85c", "#e07b8f", "#b4a7d6",
  "#76a5af", "#f0a35e", "#c3d36c", "#d98cc4", "#8fb8e8",
];

let core = null;
let mc = null;
let rowCount = 0;
let totalCount = 0;
let sortStack = [];
let selected = new Set();
let anchorRow = -1;
let searchTimer = null;
let renderPending = false;
let refreshing = false;
let historyData = null;
let serverGeom = null;
let playerGeom = null;
let lastHistoryWidth = 0;
let chartViewStart = 0;
let chartViewEnd = 0;
let chartZoomed = false;
let chartDrag = null;
let chartRenderPending = false;
let historyChartsPending = false;
let currentView = "table";
let dailyData = null;
let dailyMode = "day";
let dailyGeom = null;
let dailyRenderPending = false;
let onlineData = null;
let onlineGeom = null;
let onlineRenderPending = false;
let onlineRange = { start: 0, end: 0, zoomed: false };
let versionData = null;
let versionGeom = null;
let versionOtherData = null;
let versionOtherGeom = null;
let versionRenderPending = false;
let versionsSubView = "graph";
let versionHistoryData = null;
let versionHistoryGeom = null;
let versionHistoryRenderPending = false;
let versionHistoryRange = { start: 0, end: 0, zoomed: false };
let versionColorMap = new Map();

// ------------------------------------------------------------------ helpers

function setStatus(text) {
  statusEl.textContent = text;
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function assetUrl(path) {
  return new URL(path, document.baseURI).href;
}

function formatBytes(bytes) {
  const units = ["B", "KiB", "MiB", "GiB"];
  let value = Number(bytes) || 0;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function showDownloadProgress(label, loaded, total) {
  dbProgress.hidden = false;
  let text;
  const totalText = total > 0 ? formatBytes(total) : "";
  // formatBytes() is longest just below a unit boundary ("1023.9 KiB"),
  // so reserve that width from the first byte instead of letting the
  // status text grow and shove the rest of the toolbar around.
  const sizeWidth = Math.max(10, totalText.length);
  if (total > 0) {
    dbProgress.max = total;
    const shown = Math.min(loaded, total);
    dbProgress.value = shown;
    const percent = Math.min(100, Math.floor((shown / total) * 100));
    const loadedText = formatBytes(shown).padStart(sizeWidth, "\u00A0");
    const percentText = String(percent).padStart(3, "\u00A0");
    text = `${loadedText} / ${totalText} (${percentText}%)`;
  } else {
    dbProgress.removeAttribute("value");
    text = formatBytes(loaded).padStart(sizeWidth, "\u00A0");
  }
  setStatus(label ? `${label} ${text}` : text);
}

function showIndeterminateProgress(label) {
  dbProgress.hidden = false;
  dbProgress.removeAttribute("value");
  setStatus(`${label}…`);
}

function hideProgress() {
  dbProgress.hidden = true;
  dbProgress.removeAttribute("value");
}

function yieldToPaint() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

const ZSTD_MAGIC = Uint8Array.of(0x28, 0xb5, 0x2f, 0xfd);
const SQLITE_MAGIC = Uint8Array.of(
  0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66,
  0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00);

function startsWithBytes(bytes, prefix) {
  if (!bytes || bytes.length < prefix.length) {
    return false;
  }
  for (let i = 0; i < prefix.length; i += 1) {
    if (bytes[i] !== prefix[i]) {
      return false;
    }
  }
  return true;
}

async function readPrefix(reader, minimum, noteBytes) {
  const chunks = [];
  let size = 0;
  while (size < minimum) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (value && value.length) {
      chunks.push(value);
      size += value.length;
      noteBytes(value.length);
    }
  }
  if (chunks.length === 1) {
    return chunks[0];
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

async function streamResponseToFile(response, path, label, options = {}) {
  const decompress = Boolean(options.decompress);
  const sniff = Boolean(options.sniff);
  const lengthHeader = response.headers.get("Content-Length");
  let total = lengthHeader ? Number(lengthHeader) : 0;
  let loaded = 0;
  let lastPaint = 0;
  const noteBytes = (count) => {
    loaded += count;
    const now = performance.now();
    if (now - lastPaint >= 100 || (total > 0 && loaded >= total)) {
      showDownloadProgress(label, loaded, total);
      lastPaint = now;
    }
  };
  showDownloadProgress(label, 0, total);
  const reader = response.body && typeof response.body.getReader === "function"
    ? response.body.getReader()
    : null;
  let fd = null;
  const write = (chunk) => {
    if (fd !== null && chunk && chunk.length) {
      core.FS.write(fd, chunk, 0, chunk.length);
    }
  };
  let decompressor = null;
  try {
    try {
      core.FS.unlink(path);
    } catch (error) {
      // No previous copy.
    }
    fd = core.FS.open(path, "w");
    let mode = decompress ? "zstd" : "raw";
    let first = null;
    if (sniff) {
      if (reader) {
        first = await readPrefix(reader, 16, noteBytes);
      } else {
        first = new Uint8Array(await response.arrayBuffer());
        noteBytes(first.length);
      }
      if (startsWithBytes(first, ZSTD_MAGIC)) {
        mode = "zstd";
      } else if (startsWithBytes(first, SQLITE_MAGIC)) {
        // The server (or browser) already decoded the payload.
        mode = "raw";
      } else {
        throw new Error("response is not zstd or SQLite data");
      }
    }
    if (mode === "raw" && response.headers.get("Content-Encoding")) {
      // The browser already decoded the body, so Content-Length describes
      // the compressed wire size, not the bytes we are writing.
      total = 0;
    }
    if (mode === "zstd") {
      if (typeof fzstd === "undefined" || !fzstd.Decompress) {
        throw new Error("no zstd decompressor available");
      }
      decompressor = new fzstd.Decompress((chunk) => write(chunk));
    }
    if (first) {
      if (mode === "zstd") {
        decompressor.push(first);
      } else {
        write(first);
      }
    }
    if (reader) {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value && value.length) {
          noteBytes(value.length);
          if (mode === "zstd") {
            decompressor.push(value);
          } else {
            write(value);
          }
        }
      }
    } else if (!first) {
      const bytes = new Uint8Array(await response.arrayBuffer());
      noteBytes(bytes.length);
      if (mode === "zstd") {
        decompressor.push(bytes);
      } else {
        write(bytes);
      }
    }
    if (decompressor) {
      decompressor.push(new Uint8Array(0), true);
    }
    showDownloadProgress(label, loaded, total || loaded);
    core.FS.close(fd);
    fd = null;
  } catch (error) {
    if (fd !== null) {
      try {
        core.FS.close(fd);
      } catch (closeError) {
        // Already closed.
      }
    }
    try {
      core.FS.unlink(path);
    } catch (unlinkError) {
      // Nothing to clean up.
    }
    throw error;
  }
}

function loadScript(path) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = assetUrl(path);
    script.onload = () => resolve();
    script.onerror = () => reject(new Error(`could not load ${src}`));
    document.head.appendChild(script);
  });
}

function sortLabel(key) {
  return {
    ip_port: "ip",
    last_seen: "last seen",
    first_seen: "first seen",
    times_seen: "times seen",
    online_names: "online names",
    seen_names: "seen names",
    status: "status",
  }[key] || key;
}

function sortSpec() {
  return sortStack
    .map((item) => `${item.key}:${item.desc ? "desc" : "asc"}`)
    .join(",");
}

function sortStackLabel() {
  return sortStack
    .slice()
    .reverse()
    .map((item) => `${sortLabel(item.key)} ${item.desc ? "▼" : "▲"}`)
    .join(", ");
}

const WIDTH_KEY = "mc-webui.column-widths";

function loadWidths() {
  try {
    const saved = JSON.parse(localStorage.getItem(WIDTH_KEY) || "null");
    if (!Array.isArray(saved) || saved.length !== COLUMNS.length) {
      return;
    }
    for (let i = 0; i < COLUMNS.length; i += 1) {
      const width = Number(saved[i]);
      if (Number.isFinite(width)) {
        COLUMNS[i].width = Math.max(40, Math.min(1200, Math.round(width)));
      }
    }
  } catch (error) {
    // Ignore unreadable/corrupt saved widths.
  }
}

function saveWidths() {
  try {
    localStorage.setItem(
      WIDTH_KEY,
      JSON.stringify(COLUMNS.map((column) => column.width)),
    );
  } catch (error) {
    // Storage can be disabled; resizing still works for this page.
  }
}

function setColumns() {
  const columns = visibleColumns();
  const spec = columns.map((column) => `${column.width}px`).join(" ");
  grid.style.setProperty("--cols", spec);
  grid.style.width = `${columns.reduce((sum, column) => sum + column.width, 0)}px`;
}

function relayout() {
  bodyEl.style.height = `${rowCount * ROW_HEIGHT}px`;
}

function showDetail(row) {
  if (row < 0 || row >= rowCount) {
    detailEl.textContent = HELP;
    hideHistory();
    return;
  }
  detailEl.textContent = mc.detail(row);
  showHistory(row);
}

function showHelp() {
  detailEl.textContent = HELP;
  hideHistory();
}

// ------------------------------------------------------------ history charts

function hideHistory() {
  historyEl.hidden = true;
  historyTip.hidden = true;
  serverGeom = null;
  playerGeom = null;
  historyData = null;
  chartViewStart = 0;
  chartViewEnd = 0;
  chartZoomed = false;
  chartDrag = null;
  resetZoomBtn.hidden = true;
}

function chartTime(epoch) {
  if (!epoch || epoch <= 0) {
    return "-";
  }
  const d = new Date(epoch * 1000);
  let hours = d.getHours();
  const suffix = hours >= 12 ? "PM" : "AM";
  hours %= 12;
  if (hours === 0) {
    hours = 12;
  }
  const minutes = String(d.getMinutes()).padStart(2, "0");
  return `${d.getMonth() + 1}/${d.getDate()} ${hours}:${minutes} ${suffix}`;
}

function historyRange(points, players) {
  let lo = 0;
  let hi = 0;
  for (const point of points) {
    const t = Number(point.t) || 0;
    if (t <= 0) {
      continue;
    }
    if (!lo || t < lo) {
      lo = t;
    }
    if (t > hi) {
      hi = t;
    }
  }
  if (!lo) {
    for (const player of players) {
      for (const raw of player.times || []) {
        const t = Number(raw) || 0;
        if (t <= 0) {
          continue;
        }
        if (!lo || t < lo) {
          lo = t;
        }
        if (t > hi) {
          hi = t;
        }
      }
    }
  }
  if (!lo) {
    return [0, 0];
  }
  if (hi <= lo) {
    hi = lo + 3600;
  }
  return [lo, hi];
}

function fullChartRange() {
  return historyRange((historyData && historyData.points) || [],
                      (historyData && historyData.players) || []);
}

function defaultChartRange() {
  const full = fullChartRange();
  if (!full[0] && !full[1]) {
    return full;
  }
  return [Math.max(full[0], full[1] - DEFAULT_HISTORY_WINDOW), full[1]];
}

function resetChartViewToDefault() {
  const full = fullChartRange();
  const view = defaultChartRange();
  chartViewStart = view[0];
  chartViewEnd = view[1];
  chartZoomed = view[0] > full[0] + 0.001 || view[1] < full[1] - 0.001;
  renderHistory();
}

function currentChartRange() {
  const full = fullChartRange();
  let start = chartViewStart;
  let end = chartViewEnd;
  if (!start || !end || end <= start) {
    return full;
  }
  if (start < full[0]) {
    start = full[0];
  }
  if (end > full[1]) {
    end = full[1];
  }
  if (end <= start) {
    return full;
  }
  return [start, end];
}

function scheduleChartRender() {
  if (chartRenderPending) {
    return;
  }
  chartRenderPending = true;
  requestAnimationFrame(() => {
    chartRenderPending = false;
    renderHistory();
  });
}

function setChartView(start, end) {
  const full = fullChartRange();
  if (!full[0] && !full[1]) {
    return;
  }
  let span = Math.max(0.001, end - start);
  const fullSpan = Math.max(0.001, full[1] - full[0]);
  if (span >= fullSpan * 0.999) {
    chartViewStart = full[0];
    chartViewEnd = full[1];
    chartZoomed = false;
  } else {
    if (start < full[0]) {
      start = full[0];
      end = start + span;
    }
    if (end > full[1]) {
      end = full[1];
      start = end - span;
    }
    if (start < full[0]) {
      start = full[0];
      end = start + span;
    }
    chartViewStart = start;
    chartViewEnd = end;
    chartZoomed = true;
  }
  scheduleChartRender();
}

function resetChartView() {
  const full = fullChartRange();
  chartViewStart = full[0];
  chartViewEnd = full[1];
  chartZoomed = false;
  renderHistory();
}

function zoomChartAt(deltaY, x, width, left, right) {
  const full = fullChartRange();
  if ((!full[0] && !full[1]) || !deltaY) {
    return;
  }
  const view = currentChartRange();
  const plot = Math.max(1, width - left - right);
  const fraction = Math.max(0, Math.min(1, (x - left) / plot));
  const span = Math.max(0.001, view[1] - view[0]);
  const fullSpan = Math.max(0.001, full[1] - full[0]);
  const steps = Math.max(0.1, Math.min(4, Math.abs(deltaY) / 120));
  const factor = deltaY < 0 ? Math.pow(0.5, steps) : Math.pow(2.0, steps);
  const minSpan = Math.min(fullSpan, 0.5);
  let newSpan = span * factor;
  newSpan = Math.max(minSpan, Math.min(fullSpan, newSpan));
  const anchor = view[0] + fraction * span;
  const newStart = anchor - fraction * newSpan;
  setChartView(newStart, newStart + newSpan);
}

function panChartPixels(dx, width, left, right) {
  if (!chartZoomed) {
    return;
  }
  const view = currentChartRange();
  const span = Math.max(0.001, view[1] - view[0]);
  const plot = Math.max(1, width - left - right);
  const delta = (-dx / plot) * span;
  setChartView(view[0] + delta, view[1] + delta);
}

function pointsTimeRange(points, pad = 1800) {
  let lo = 0;
  let hi = 0;
  for (const point of points || []) {
    const t = Number(point.t) || 0;
    if (t <= 0) {
      continue;
    }
    if (!lo || t < lo) {
      lo = t;
    }
    if (t > hi) {
      hi = t;
    }
  }
  if (!lo) {
    return [0, 0];
  }
  if (hi <= lo) {
    lo -= pad;
    hi += pad;
  }
  return [lo, hi];
}

function currentViewRange(state, full) {
  if (!full[0] && !full[1]) {
    return full;
  }
  let start = state.start;
  let end = state.end;
  if (!start || !end || end <= start) {
    return full;
  }
  if (start < full[0]) {
    start = full[0];
  }
  if (end > full[1]) {
    end = full[1];
  }
  if (end <= start) {
    return full;
  }
  return [start, end];
}

function resetViewRange(state, full) {
  state.start = full[0];
  state.end = full[1];
  state.zoomed = false;
}

function setViewRange(state, full, start, end, minSpan = 3600) {
  if (!full[0] && !full[1]) {
    return;
  }
  let span = Math.max(0.001, end - start);
  const fullSpan = Math.max(0.001, full[1] - full[0]);
  if (span >= fullSpan * 0.999) {
    state.start = full[0];
    state.end = full[1];
    state.zoomed = false;
    return;
  }
  span = Math.max(Math.min(fullSpan, minSpan), Math.min(fullSpan, span));
  if (start < full[0]) {
    start = full[0];
    end = start + span;
  }
  if (end > full[1]) {
    end = full[1];
    start = end - span;
  }
  if (start < full[0]) {
    start = full[0];
    end = start + span;
  }
  state.start = start;
  state.end = end;
  state.zoomed = true;
}

function zoomViewRange(state, full, deltaY, x, width, left, right,
                       minSpan = 3600) {
  if ((!full[0] && !full[1]) || !deltaY) {
    return;
  }
  const view = currentViewRange(state, full);
  const plot = Math.max(1, width - left - right);
  const fraction = Math.max(0, Math.min(1, (x - left) / plot));
  const span = Math.max(0.001, view[1] - view[0]);
  const fullSpan = Math.max(0.001, full[1] - full[0]);
  const steps = Math.max(0.1, Math.min(4, Math.abs(deltaY) / 120));
  const factor = deltaY < 0 ? Math.pow(0.5, steps) : Math.pow(2, steps);
  const newSpan = Math.max(Math.min(fullSpan, minSpan),
                           Math.min(fullSpan, span * factor));
  const anchor = view[0] + fraction * span;
  const newStart = anchor - fraction * newSpan;
  setViewRange(state, full, newStart, newStart + newSpan, minSpan);
}

function panViewRange(state, full, dx, width, left, right) {
  if (!state.zoomed) {
    return;
  }
  const view = currentViewRange(state, full);
  const span = Math.max(0.001, view[1] - view[0]);
  const plot = Math.max(1, width - left - right);
  const delta = (-dx / plot) * span;
  setViewRange(state, full, view[0] + delta, view[1] + delta);
}

function chartSetup(canvas, height) {
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(80, canvas.clientWidth || 320);
  canvas.style.height = `${height}px`;
  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const style = getComputedStyle(canvas);
  return {
    ctx,
    w: width,
    h: height,
    text: style.color || "#cccccc",
  };
}

function peakPlayers(points) {
  let peak = 1;
  let counted = false;
  for (const point of points) {
    if (point.p !== null && point.p !== undefined) {
      peak = Math.max(peak, Number(point.p) || 0);
      counted = true;
    }
  }
  if (!counted) {
    // Backfilled rows have no observed count; use capacity for scale.
    for (const point of points) {
      if (point.m !== null && point.m !== undefined) {
        peak = Math.max(peak, Number(point.m) || 0);
      }
    }
  }
  return Math.max(1, peak);
}

function appendLinePath(ctx, points) {
  for (let i = 1; i < points.length; i += 1) {
    ctx.lineTo(points[i].x, points[i].y);
  }
}

function drawLineChart({
  canvas, height, points, series, t0, t1, left, right, top, bottom,
  color = CHART_COLORS[0], hover = -1, emptyText = "", noValueText = "",
  zeroBased = false, scaleAll = false, targetSteps = 5, minTop = 0,
  formatValue = (value) => Number.isInteger(value)
    ? value.toLocaleString() : value.toFixed(1),
}) {
  const { ctx, w, h, text } = chartSetup(canvas, height);
  const span = Math.max(1, t1 - t0);
  const inputSeries = series || [{
    points: points || [],
    color,
    fill: true,
  }];
  const normalized = inputSeries.map((entry) => ({
    color: entry.color || color,
    fill: entry.fill !== false,
    points: (entry.points || []).slice().sort((a, b) => a.t - b.t),
  }));
  const timeSet = new Set();
  for (const entry of normalized) {
    for (const point of entry.points) {
      timeSet.add(point.t);
    }
  }
  const allTimes = Array.from(timeSet).sort((a, b) => a - b);
  const visibleTimes = allTimes.filter((t) => t >= t0 && t <= t1);

  const numericAt = (value) => value !== null && value !== undefined &&
    Number.isFinite(Number(value));
  let scaleValues = [];
  for (const entry of normalized) {
    for (const point of entry.points) {
      if (!numericAt(point.value)) {
        continue;
      }
      if (scaleAll || (point.t >= t0 && point.t <= t1)) {
        scaleValues.push(Number(point.value) || 0);
      }
    }
  }
  if (!scaleValues.length) {
    for (const entry of normalized) {
      for (const point of entry.points) {
        if (numericAt(point.value)) {
          scaleValues.push(Number(point.value) || 0);
        }
      }
    }
  }
  const hasValues = scaleValues.length > 0;
  let minRaw;
  let maxRaw;
  if (hasValues) {
    minRaw = zeroBased ? 0 : Math.min(...scaleValues);
    maxRaw = Math.max(...scaleValues);
    maxRaw = Math.max(maxRaw, minTop);
  } else {
    minRaw = 0;
    maxRaw = 1;
  }
  const { bottom: valueMin, top: valueMax, steps } = hasValues
    ? niceRange(minRaw, maxRaw, targetSteps)
    : { bottom: 0, top: 1, steps: 1 };
  const valueSpan = Math.max(1, valueMax - valueMin);
  const mid = "rgba(128,128,128,0.4)";

  ctx.font = "11px ui-monospace, monospace";
  ctx.textBaseline = "middle";
  let maxLabelWidth = 0;
  for (let g = 0; g <= steps; g += 1) {
    const value = valueMin + (valueSpan * g) / steps;
    maxLabelWidth = Math.max(
      maxLabelWidth, ctx.measureText(formatValue(value)).width);
  }
  const plotLeft = Math.max(left, Math.ceil(maxLabelWidth) + 12);
  const pw = Math.max(1, w - plotLeft - right);
  const ph = Math.max(1, h - top - bottom);
  for (let g = 0; g <= steps; g += 1) {
    const value = valueMin + (valueSpan * g) / steps;
    const y = top + ph - (ph * g) / steps;
    ctx.strokeStyle = mid;
    ctx.globalAlpha = g === 0 ? 0.8 : 0.45;
    ctx.beginPath();
    ctx.moveTo(plotLeft, y + 0.5);
    ctx.lineTo(plotLeft + pw, y + 0.5);
    ctx.stroke();
    ctx.globalAlpha = 0.75;
    ctx.fillStyle = text;
    ctx.textAlign = "right";
    ctx.fillText(formatValue(value), plotLeft - 5, y);
  }
  ctx.globalAlpha = 1;

  const xAt = (t) => plotLeft + (((t - t0) / span) * pw);
  const yAt = (value) => {
    const ratio = (value - valueMin) / valueSpan;
    return top + ph - Math.max(0, Math.min(1, ratio)) * ph;
  };
  const base = top + ph;
  const rendered = normalized.map((entry) => {
    const segments = [];
    let current = [];
    for (const point of entry.points) {
      if (!numericAt(point.value)) {
        if (current.length) {
          segments.push(current);
          current = [];
        }
        continue;
      }
      current.push({
        x: xAt(point.t),
        y: yAt(Number(point.value)),
        point,
      });
    }
    if (current.length) {
      segments.push(current);
    }
    return { ...entry, segments };
  });

  ctx.save();
  ctx.beginPath();
  ctx.rect(plotLeft, top, pw, ph);
  ctx.clip();
  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  for (const entry of rendered) {
    for (const segment of entry.segments) {
      if (segment.length < 2) {
        continue;
      }
      if (entry.fill) {
        ctx.beginPath();
        ctx.moveTo(segment[0].x, base);
        ctx.lineTo(segment[0].x, segment[0].y);
        appendLinePath(ctx, segment);
        ctx.lineTo(segment[segment.length - 1].x, base);
        ctx.closePath();
        ctx.fillStyle = entry.color;
        ctx.globalAlpha = 0.15;
        ctx.fill();
        ctx.globalAlpha = 1;
      }
      ctx.beginPath();
      ctx.moveTo(segment[0].x, segment[0].y);
      appendLinePath(ctx, segment);
      ctx.strokeStyle = entry.color;
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
  }
  ctx.restore();

  if (hover >= 0 && hover < visibleTimes.length) {
    const x = xAt(visibleTimes[hover]);
    ctx.strokeStyle = text;
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x, top);
    ctx.lineTo(x, base);
    ctx.stroke();
    ctx.globalAlpha = 1;
    for (const entry of normalized) {
      const point = entry.points.find((item) => item.t === visibleTimes[hover]);
      if (!point || !numericAt(point.value)) {
        continue;
      }
      ctx.fillStyle = CHART_COLORS[2];
      ctx.beginPath();
      ctx.arc(x, yAt(Number(point.value)), 3, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  const tickCount = Math.max(2, Math.min(5, Math.floor(pw / 120) + 1));
  ctx.fillStyle = text;
  ctx.globalAlpha = 0.7;
  ctx.textBaseline = "alphabetic";
  for (let i = 0; i < tickCount; i += 1) {
    const fraction = tickCount === 1 ? 0.5 : i / (tickCount - 1);
    const t = t0 + span * fraction;
    let align = "center";
    let x = plotLeft + pw * fraction;
    if (i === 0) {
      align = "left";
      x = plotLeft;
    } else if (i === tickCount - 1) {
      align = "right";
      x = plotLeft + pw;
    }
    ctx.textAlign = align;
    ctx.fillText(chartTime(t), x, h - 9);
  }
  ctx.globalAlpha = 1;

  if (!visibleTimes.length) {
    ctx.fillStyle = text;
    ctx.globalAlpha = 0.6;
    ctx.textAlign = "center";
    ctx.fillText(emptyText || "No data", plotLeft + pw / 2, top + ph / 2);
    ctx.globalAlpha = 1;
  } else if (!hasValues) {
    ctx.fillStyle = text;
    ctx.globalAlpha = 0.6;
    ctx.textAlign = "center";
    ctx.fillText(noValueText || emptyText || "No data",
                 plotLeft + pw / 2, top + ph / 2);
    ctx.globalAlpha = 1;
  }

  const single = normalized.length === 1
    ? normalized[0].points.filter(
        (point) => point.t >= t0 && point.t <= t1,
      )
    : null;
  return {
    left: plotLeft, top, pw, ph, t0, t1, span, series: normalized,
    points: normalized.length === 1 ? normalized[0].points : [],
    visible: single, visibleTimes, hover,
  };
}

function lineChartIndexAt(canvas, geom, clientX) {
  if (!geom) {
    return -1;
  }
  const rect = canvas.getBoundingClientRect();
  const x = clientX - rect.left;
  if (x < geom.left || x > geom.left + geom.pw) {
    return -1;
  }
  const target = geom.t0 +
    ((x - geom.left) / geom.pw) * geom.span;
  const times = geom.visibleTimes || geom.visible || [];
  let best = -1;
  let bestDistance = Infinity;
  for (let i = 0; i < times.length; i += 1) {
    const t = typeof times[i] === "number" ? times[i] : times[i].t;
    const distance = Math.abs(t - target);
    if (distance < bestDistance) {
      best = i;
      bestDistance = distance;
    }
  }
  return best;
}

function drawServerChart(points) {
  if (!points.length) {
    serverGeom = null;
    return;
  }
  const chartPoints = points
    .map((point) => ({
      t: Number(point.t) || 0,
      value: point.p === null || point.p === undefined
        ? null : Number(point.p) || 0,
      p: point.p,
      m: point.m,
    }))
    .filter((point) => point.t > 0);
  const [t0, t1] = currentChartRange();
  const hover = serverGeom ? serverGeom.hover : -1;
  serverGeom = drawLineChart({
    canvas: serverChart,
    height: 150,
    points: chartPoints,
    t0,
    t1,
    left: 40,
    right: 8,
    top: 10,
    bottom: 22,
    color: CHART_COLORS[0],
    hover,
    zeroBased: true,
    emptyText: "No sightings in this zoom window",
    noValueText: "No player counts recorded for these sightings",
  });
}

function drawPlayerChart(players) {
  const sorted = players.slice().sort((a, b) => {
    const at = (a.times || []).length;
    const bt = (b.times || []).length;
    return bt - at || String(a.name).localeCompare(String(b.name));
  });
  const maxRows = 10;
  const shown = Math.min(sorted.length, maxRows);
  const overflow = sorted.length - shown;
  const height = 24 + shown * 13 + (overflow ? 13 : 0);
  const { ctx, w, h, text } = chartSetup(playerChart, height);
  const left = 92;
  const right = 8;
  const top = 6;
  const rowHeight = 13;
  const pw = Math.max(1, w - left - right);
  const [t0, t1] = currentChartRange();
  const span = Math.max(1, t1 - t0);
  const mid = "rgba(128,128,128,0.35)";
  const rows = [];

  ctx.font = "11px ui-monospace, monospace";
  ctx.textBaseline = "middle";
  for (let r = 0; r < shown; r += 1) {
    const player = sorted[r];
    const centerY = top + rowHeight * r + rowHeight / 2;
    const color = CHART_COLORS[r % CHART_COLORS.length];

    ctx.strokeStyle = mid;
    ctx.beginPath();
    ctx.moveTo(left, centerY + 0.5);
    ctx.lineTo(left + pw, centerY + 0.5);
    ctx.stroke();

    let name = String(player.name || "");
    if (name.length > 13) {
      name = `${name.substring(0, 12)}…`;
    }
    ctx.fillStyle = text;
    ctx.globalAlpha = 0.9;
    ctx.textAlign = "left";
    ctx.fillText(name, 4, centerY);
    ctx.globalAlpha = 1;

    const times = (player.times || []).map(Number);
    const eventXs = times.map(
      (t) => left + (((t || t0) - t0) / span) * pw,
    );
    ctx.save();
    ctx.beginPath();
    ctx.rect(left, top, pw, h - top - 8);
    ctx.clip();
    ctx.fillStyle = color;
    for (let k = 0; k < times.length; k += 1) {
      const x = eventXs[k];
      ctx.beginPath();
      ctx.arc(x, centerY, 1.7, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
    rows.push({ player, centerY, times, xs: eventXs });
  }

  if (overflow > 0) {
    ctx.fillStyle = text;
    ctx.globalAlpha = 0.6;
    ctx.textAlign = "left";
    ctx.fillText(`+${overflow} more player(s)`, 4, top + rowHeight * shown + rowHeight / 2);
    ctx.globalAlpha = 1;
  }

  playerGeom = { left, pw, t0, span, rowHeight, rows };
}

function scheduleHistoryChartsRender() {
  if (historyChartsPending) {
    return;
  }
  historyChartsPending = true;
  requestAnimationFrame(() => {
    historyChartsPending = false;
    if (!historyData || historyEl.hidden) {
      return;
    }
    if (!serverChart.hidden) {
      drawServerChart(historyData.points || []);
    }
    if (!playerChart.hidden) {
      drawPlayerChart(historyData.players || []);
    }
  });
}

function renderHistory() {
  if (!historyData) {
    return;
  }
  const points = historyData.points || [];
  const players = historyData.players || [];
  resetZoomBtn.hidden = !chartZoomed;
  if (!points.length && !players.length) {
    historyEl.hidden = false;
    serverTitle.hidden = true;
    serverChart.hidden = true;
    playerTitle.hidden = true;
    playerChart.hidden = true;
    historyEmpty.hidden = false;
    historyEmpty.textContent = "No sighting history recorded for this server.";
    hideTip();
    return;
  }

  historyEl.hidden = false;
  historyEmpty.hidden = true;

  if (points.length) {
    serverTitle.hidden = false;
    serverChart.hidden = false;
    const peak = peakPlayers(points);
    serverTitle.textContent = `SIGHTINGS • PEAK ${peak}`;
    drawServerChart(points);
  } else {
    serverTitle.hidden = true;
    serverChart.hidden = true;
    serverGeom = null;
  }

  if (players.length) {
    playerTitle.hidden = false;
    playerChart.hidden = false;
    playerTitle.textContent = "PLAYER ACTIVITY";
    drawPlayerChart(players);
  } else {
    playerTitle.hidden = true;
    playerChart.hidden = true;
    playerGeom = null;
  }
  hideTip();
}

function showHistory(row) {
  if (!mc || row < 0 || row >= rowCount) {
    hideHistory();
    return;
  }
  try {
    historyData = JSON.parse(mc.history(mc.ip(row)));
  } catch (error) {
    historyData = { points: [], players: [] };
  }
  if (!historyData || !Array.isArray(historyData.points)) {
    historyData = { points: [], players: [] };
  }
  if (!Array.isArray(historyData.players)) {
    historyData.players = [];
  }
  // Unknown player counts are not sighting samples: drop them so they do
  // not count toward sightings, stretch the time range, or show a tooltip.
  historyData.points = historyData.points.filter((point) => {
    if (!point) {
      return false;
    }
    const t = Number(point.t) || 0;
    const p = point.p;
    return t > 0 && p !== null && p !== undefined &&
      Number.isFinite(Number(p));
  });
  chartDrag = null;
  resetChartViewToDefault();
}

function hideTip() {
  historyTip.hidden = true;
}

function showTip(text, clientX, clientY) {
  historyTip.textContent = text;
  historyTip.hidden = false;
  const rect = historyEl.getBoundingClientRect();
  const width = historyTip.offsetWidth || 180;
  const height = historyTip.offsetHeight || 20;
  const maxX = Math.max(4, rect.width - width - 4);
  const maxY = Math.max(4, rect.height - height - 4);
  const x = Math.max(4, Math.min(maxX, clientX - rect.left + 10));
  const y = Math.max(4, Math.min(maxY, clientY - rect.top - height - 10));
  historyTip.style.left = `${x}px`;
  historyTip.style.top = `${y}px`;
}

function inspectServerChart(clientX, clientY) {
  if (!serverGeom || !serverGeom.visible.length) {
    hideTip();
    return;
  }
  const index = lineChartIndexAt(serverChart, serverGeom, clientX);
  if (index < 0) {
    if (serverGeom.hover >= 0) {
      serverGeom.hover = -1;
      scheduleHistoryChartsRender();
    }
    hideTip();
    return;
  }
  if (index !== serverGeom.hover) {
    serverGeom.hover = index;
    scheduleHistoryChartsRender();
  }
  const point = serverGeom.visible[index];
  const players = `${point.p} player${Number(point.p) === 1 ? "" : "s"}`;
  showTip(`${chartTime(point.t)} — ${players}`, clientX, clientY);
}

function clearServerChartHover() {
  hideTip();
  if (serverGeom && serverGeom.hover >= 0) {
    serverGeom.hover = -1;
    scheduleHistoryChartsRender();
  }
}

function inspectPlayerChart(clientX, clientY) {
  if (!playerGeom || !playerGeom.rows.length) {
    hideTip();
    return;
  }
  const rect = playerChart.getBoundingClientRect();
  const x = clientX - rect.left;
  const y = clientY - rect.top;
  if (x < playerGeom.left || x > playerGeom.left + playerGeom.pw) {
    hideTip();
    return;
  }
  const row = playerGeom.rows.find(
    (entry) => Math.abs(y - entry.centerY) <= playerGeom.rowHeight / 2,
  );
  if (!row || !row.times.length) {
    hideTip();
    return;
  }
  const target = playerGeom.t0 + ((x - playerGeom.left) / playerGeom.pw) *
                 playerGeom.span;
  let best = row.times[0];
  for (const time of row.times) {
    if (Math.abs(time - target) < Math.abs(best - target)) {
      best = time;
    }
  }
  showTip(`${row.player.name} — ${chartTime(best)}`, clientX, clientY);
}

function clearPlayerChartHover() {
  hideTip();
}

serverChart.addEventListener("mousemove", (event) => {
  if (chartDrag) {
    clearServerChartHover();
    return;
  }
  inspectServerChart(event.clientX, event.clientY);
});
playerChart.addEventListener("mousemove", (event) => {
  if (chartDrag) {
    clearPlayerChartHover();
    return;
  }
  inspectPlayerChart(event.clientX, event.clientY);
});
serverChart.addEventListener("mouseleave", clearServerChartHover);
playerChart.addEventListener("mouseleave", clearPlayerChartHover);

function attachChartControls(canvas, left, right, handlers = {}) {
  const pan = handlers.pan || panChartPixels;
  const zoom = handlers.zoom || zoomChartAt;
  const reset = handlers.reset || resetChartView;
  const inspect = handlers.inspect || null;
  const clearHover = handlers.clearHover || (() => {});
  const isZoomed = handlers.isZoomed || (() => chartZoomed);
  const leftEdge = () => (typeof left === "function" ? left() : left);
  const touches = new Map();
  let pinch = null;
  let touchGesture = null;

  function capture(id) {
    try {
      canvas.setPointerCapture(id);
    } catch (error) {
      // Pointer capture is best-effort.
    }
  }

  function release(id) {
    try {
      canvas.releasePointerCapture(id);
    } catch (error) {
      // Already released.
    }
  }

  function beginPinch() {
    const points = Array.from(touches.values());
    if (points.length < 2) {
      pinch = null;
      return;
    }
    const a = points[0];
    const b = points[1];
    pinch = {
      dist: Math.hypot(b.x - a.x, b.y - a.y),
      midX: (a.x + b.x) / 2,
    };
  }

  canvas.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "mouse") {
      if (event.button !== 0) {
        return;
      }
      chartDrag = {
        pointerId: event.pointerId,
        lastX: event.clientX,
        canvas,
        left: leftEdge(),
        right,
        pan,
      };
      capture(event.pointerId);
      clearHover();
      event.preventDefault();
      return;
    }
    event.preventDefault();
    touches.set(event.pointerId, {
      x: event.clientX,
      y: event.clientY,
    });
    capture(event.pointerId);
    if (touches.size === 1) {
      pinch = null;
      touchGesture = {
        pointerId: event.pointerId,
        startX: event.clientX,
        startY: event.clientY,
        lastX: event.clientX,
        moved: false,
      };
      if (inspect) {
        inspect(event.clientX, event.clientY);
      }
    } else {
      touchGesture = null;
      beginPinch();
      clearHover();
    }
  }, { passive: false });

  canvas.addEventListener("pointermove", (event) => {
    if (event.pointerType === "mouse") {
      if (!chartDrag || event.pointerId !== chartDrag.pointerId) {
        return;
      }
      const dx = event.clientX - chartDrag.lastX;
      chartDrag.lastX = event.clientX;
      if (Math.abs(dx) >= 0.5) {
        chartDrag.pan(dx, chartDrag.canvas.clientWidth,
                      chartDrag.left, chartDrag.right);
      }
      event.preventDefault();
      return;
    }
    const touch = touches.get(event.pointerId);
    if (!touch) {
      return;
    }
    touch.x = event.clientX;
    touch.y = event.clientY;
    if (touches.size >= 2) {
      const points = Array.from(touches.values());
      const a = points[0];
      const b = points[1];
      const dist = Math.hypot(b.x - a.x, b.y - a.y);
      const midX = (a.x + b.x) / 2;
      if (pinch && pinch.dist > 0 && dist > 0) {
        const rect = canvas.getBoundingClientRect();
        const deltaY = 120 * Math.log2(pinch.dist / dist);
        if (Math.abs(deltaY) > 0.01) {
          zoom(deltaY, midX - rect.left, canvas.clientWidth,
               leftEdge(), right);
        }
      }
      pinch = { dist, midX };
      event.preventDefault();
      return;
    }
    if (!touchGesture || touchGesture.pointerId !== event.pointerId) {
      event.preventDefault();
      return;
    }
    const dxTotal = event.clientX - touchGesture.startX;
    const dyTotal = event.clientY - touchGesture.startY;
    const zoomed = isZoomed();
    if (!touchGesture.moved &&
        Math.hypot(dxTotal, dyTotal) > 8) {
      touchGesture.moved = true;
      if (zoomed) {
        clearHover();
      }
    }
    if (touchGesture.moved && zoomed) {
      const dx = event.clientX - touchGesture.lastX;
      touchGesture.lastX = event.clientX;
      if (Math.abs(dx) >= 0.5) {
        pan(dx, canvas.clientWidth, leftEdge(), right);
      }
    } else if (inspect) {
      inspect(event.clientX, event.clientY);
    }
    event.preventDefault();
  }, { passive: false });

  function endTouch(event) {
    const touch = touches.get(event.pointerId);
    if (!touch) {
      return;
    }
    touches.delete(event.pointerId);
    release(event.pointerId);
    if (touches.size < 2) {
      pinch = null;
    }
    if (touchGesture && touchGesture.pointerId === event.pointerId) {
      touchGesture = null;
    }
    if (event.type === "pointercancel" && touches.size === 0) {
      clearHover();
    }
  }

  canvas.addEventListener("pointerup", (event) => {
    if (event.pointerType === "mouse") {
      if (!chartDrag || event.pointerId !== chartDrag.pointerId) {
        return;
      }
      release(event.pointerId);
      chartDrag = null;
      return;
    }
    endTouch(event);
    event.preventDefault();
  }, { passive: false });
  canvas.addEventListener("pointercancel", (event) => {
    if (event.pointerType === "mouse") {
      if (!chartDrag || event.pointerId !== chartDrag.pointerId) {
        return;
      }
      release(event.pointerId);
      chartDrag = null;
      return;
    }
    endTouch(event);
  });
  canvas.addEventListener("wheel", (event) => {
    event.preventDefault();
    const rect = canvas.getBoundingClientRect();
    zoom(event.deltaY, event.clientX - rect.left,
         canvas.clientWidth, leftEdge(), right);
  }, { passive: false });
  canvas.addEventListener("dblclick", (event) => {
    event.preventDefault();
    reset();
  });
}

// Touch inspection for charts that do not pan or zoom (bars and pie slices).
function attachTouchHover(canvas, inspect, clearHover) {
  let activeId = null;
  canvas.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "mouse") {
      return;
    }
    activeId = event.pointerId;
    inspect(event.clientX, event.clientY);
  });
  canvas.addEventListener("pointermove", (event) => {
    if (activeId !== event.pointerId) {
      return;
    }
    inspect(event.clientX, event.clientY);
  });
  const finish = (event) => {
    if (activeId !== event.pointerId) {
      return;
    }
    if (event.type === "pointercancel") {
      clearHover();
    }
    activeId = null;
  };
  canvas.addEventListener("pointerup", finish);
  canvas.addEventListener("pointercancel", finish);
}

attachChartControls(serverChart, () => (serverGeom ? serverGeom.left : 40), 8, {
  inspect: inspectServerChart,
  clearHover: clearServerChartHover,
  isZoomed: () => chartZoomed,
});
attachChartControls(playerChart, 92, 8, {
  inspect: inspectPlayerChart,
  clearHover: clearPlayerChartHover,
  isZoomed: () => chartZoomed,
});
attachChartControls(onlineChart, () => (onlineGeom ? onlineGeom.left : 64), 14, {
  pan: onlinePan,
  zoom: onlineZoom,
  reset: resetOnlineView,
  inspect: inspectOnlineChart,
  clearHover: clearOnlineChartHover,
  isZoomed: () => onlineRange.zoomed,
});
attachChartControls(versionHistoryChart,
                    () => (versionHistoryGeom ? versionHistoryGeom.left : 64), 14, {
  pan: versionHistoryPan,
  zoom: versionHistoryZoom,
  reset: resetVersionHistoryView,
  inspect: inspectVersionHistoryChart,
  clearHover: clearVersionHistoryChartHover,
  isZoomed: () => versionHistoryRange.zoomed,
});
resetZoomBtn.addEventListener("click", resetChartView);
onlineResetZoom.addEventListener("click", resetOnlineView);
versionHistoryReset.addEventListener("click", resetVersionHistoryView);

new ResizeObserver((entries) => {
  const width = Math.round(entries[0].contentRect.width);
  if (width === lastHistoryWidth) {
    return;
  }
  lastHistoryWidth = width;
  if (historyData && !historyEl.hidden) {
    renderHistory();
  }
}).observe(detailPane);

// --------------------------------------------------------------- daily graph

const MONTHS = [
  "Jan", "Feb", "Mar", "Apr", "May", "Jun",
  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const EASTERN_DAY_FORMAT = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/New_York",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});

function easternDay(epochSeconds) {
  const parts = EASTERN_DAY_FORMAT.formatToParts(
    new Date((Number(epochSeconds) || 0) * 1000),
  );
  let year = "";
  let month = "";
  let day = "";
  for (const part of parts) {
    if (part.type === "year") {
      year = part.value;
    } else if (part.type === "month") {
      month = part.value;
    } else if (part.type === "day") {
      day = part.value;
    }
  }
  return year && month && day ? `${year}-${month}-${day}` : "";
}

function dailyDateLabel(day, long) {
  const date = new Date(`${day}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) {
    return day;
  }
  const label = `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}`;
  return long ? `${label}, ${date.getUTCFullYear()}` : label;
}

const EASTERN_HOUR_FORMAT = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/New_York",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

function dailyHourLabel(hour, long) {
  const date = new Date((Number(hour) || 0) * 1000);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  const label = EASTERN_HOUR_FORMAT.format(date).replace(",", "");
  return long ? `${label} ET` : label;
}

const EASTERN_HOUR_NUMBER_FORMAT = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/New_York",
  hour: "2-digit",
  hourCycle: "h23",
});

function easternHourOfDay(epochSeconds) {
  const parts = EASTERN_HOUR_NUMBER_FORMAT.formatToParts(
    new Date((Number(epochSeconds) || 0) * 1000),
  );
  for (const part of parts) {
    if (part.type === "hour") {
      const hour = Number(part.value) % 24;
      if (Number.isFinite(hour)) {
        return hour;
      }
    }
  }
  return 0;
}

// Earlier first_seen data contains a one-day spike that dominates the
// chart, so the daily graph starts after it.
const DAILY_GRAPH_MIN_DAY = "2026-12-02";

function buildDailyPoints(hours) {
  if (!Array.isArray(hours) || !hours.length) {
    return [];
  }
  const counts = new Map();
  for (const entry of hours) {
    const hour = Number(entry.h) || 0;
    if (hour <= 0) {
      continue;
    }
    const day = easternDay(hour);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) {
      continue;
    }
    counts.set(day, (counts.get(day) || 0) + (Number(entry.n) || 0));
  }
  const keys = Array.from(counts.keys()).sort();
  if (!keys.length) {
    return [];
  }
  const points = [];
  const end = Date.parse(`${keys[keys.length - 1]}T00:00:00Z`);
  for (let time = Date.parse(`${keys[0]}T00:00:00Z`); time <= end;
       time += 86400000) {
    const day = new Date(time).toISOString().slice(0, 10);
    points.push({ day, n: counts.get(day) || 0 });
  }
  return points.filter((point) => point.day >= DAILY_GRAPH_MIN_DAY);
}

const DAILY_HOURLY_MAX_HOURS = 24 * 14;  // keep the hourly view readable

function buildHourlyPoints(hours) {
  if (!Array.isArray(hours) || !hours.length) {
    return [];
  }
  const counts = new Map();
  let first = Infinity;
  let last = 0;
  for (const entry of hours) {
    const hour = Number(entry.h) || 0;
    if (hour <= 0) {
      continue;
    }
    const day = easternDay(hour);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day < DAILY_GRAPH_MIN_DAY) {
      continue;
    }
    const count = Number(entry.n) || 0;
    counts.set(hour, (counts.get(hour) || 0) + count);
    first = Math.min(first, hour);
    last = Math.max(last, hour);
  }
  if (!counts.size) {
    return [];
  }
  let start = first;
  if ((last - start) / 3600 + 1 > DAILY_HOURLY_MAX_HOURS) {
    start = last - (DAILY_HOURLY_MAX_HOURS - 1) * 3600;
  }
  start = Math.floor(start / 3600) * 3600;
  const points = [];
  for (let hour = start; hour <= last; hour += 3600) {
    points.push({ h: hour, day: easternDay(hour), n: counts.get(hour) || 0 });
  }
  return points;
}

function buildHourlyBuckets(points, windowHours) {
  const hours = Math.max(2, Math.floor(Number(windowHours) || 2));
  const buckets = [];
  let previousKey = null;
  let current = null;
  for (const point of points) {
    const localHour = easternHourOfDay(point.h);
    const bucket = Math.floor(localHour / hours);
    const day = easternDay(point.h);
    const key = `${day}:${bucket}`;
    if (key !== previousKey) {
      if (current) {
        buckets.push(current);
      }
      const bucketStartHour = bucket * hours;
      const start = point.h - (localHour - bucketStartHour) * 3600;
      current = {
        h: start,
        day: easternDay(start),
        n: Number(point.n) || 0,
      };
      previousKey = key;
    } else {
      current.n += Number(point.n) || 0;
    }
  }
  if (current) {
    buckets.push(current);
  }
  return buckets;
}

function dailyIsHourly() {
  return dailyMode !== "day";
}

function dailyBucketHours() {
  if (dailyMode === "3h") {
    return 3;
  }
  if (dailyMode === "6h") {
    return 6;
  }
  return 0;
}

function dailyModePoints() {
  if (!dailyData) {
    return [];
  }
  if (dailyMode === "day") {
    return dailyData.points || [];
  }
  const hourly = dailyData.hourly || [];
  const bucketHours = dailyBucketHours();
  return bucketHours ? buildHourlyBuckets(hourly, bucketHours) : hourly;
}

function niceTick(value) {
  if (!(value > 0)) {
    return 1;
  }
  const power = Math.pow(10, Math.floor(Math.log10(value)));
  const unit = value / power;
  const nice = unit <= 1 ? 1
    : unit <= 2 ? 2
    : unit <= 2.5 ? 2.5
    : unit <= 3 ? 3
    : unit <= 5 ? 5
    : 10;
  return Math.max(1, Math.round(nice * power));
}

function niceRange(minValue, maxValue, targetSteps = 5) {
  let low = Math.max(0, Number(minValue) || 0);
  let high = Math.max(low, Number(maxValue) || 0);
  if (high === low) {
    const pad = Math.max(1, Math.round(high * 0.01));
    low = Math.max(0, low - pad);
    high += pad;
  }
  const step = Math.max(1, niceTick((high - low) / targetSteps));
  const bottom = Math.max(0, Math.round(low));
  const steps = Math.max(1, Math.ceil((high - bottom) / step));
  return {
    bottom,
    top: bottom + step * steps,
    steps,
  };
}

function drawDailyChart() {
  const points = dailyModePoints();
  const hover = dailyGeom ? dailyGeom.hover : -1;
  if (!points.length) {
    dailyGeom = null;
    dailyChart.hidden = true;
    dailyEmpty.hidden = false;
    dailyEmpty.textContent = "No newly discovered servers recorded yet.";
    return;
  }
  dailyChart.hidden = false;
  dailyEmpty.hidden = true;

  const { ctx, w, h, text } = chartSetup(dailyChart, 320);
  const left = 54;
  const right = 14;
  const top = 18;
  const bottom = 30;
  const pw = Math.max(1, w - left - right);
  const ph = Math.max(1, h - top - bottom);
  let peakRaw = 0;
  for (const point of points) {
    peakRaw = Math.max(peakRaw, point.n);
  }
  let steps;
  let peak;
  if (peakRaw <= 5) {
    steps = Math.max(1, Math.ceil(peakRaw));
    peak = steps;
  } else {
    steps = 5;
    peak = Math.max(1, Math.round(niceTick(peakRaw / steps) * steps));
  }
  const mid = "rgba(128,128,128,0.4)";

  ctx.font = "11px ui-monospace, monospace";
  ctx.textBaseline = "middle";
  for (let g = 0; g <= steps; g += 1) {
    const value = (peak * g) / steps;
    const y = top + ph - (ph * g) / steps;
    ctx.strokeStyle = mid;
    ctx.globalAlpha = g === 0 ? 0.8 : 0.45;
    ctx.beginPath();
    ctx.moveTo(left, y + 0.5);
    ctx.lineTo(left + pw, y + 0.5);
    ctx.stroke();
    ctx.globalAlpha = 0.75;
    ctx.fillStyle = text;
    ctx.textAlign = "right";
    const label = Number.isInteger(value)
      ? value.toLocaleString()
      : value.toFixed(1);
    ctx.fillText(label, left - 5, y);
  }
  ctx.globalAlpha = 1;

  const slot = pw / points.length;
  const gap = slot >= 6 ? Math.min(2, slot * 0.2) : slot >= 2 ? 1 : 0;
  const barW = Math.max(0.75, slot - gap);
  for (let i = 0; i < points.length; i += 1) {
    const point = points[i];
    if (!point.n) {
      continue;
    }
    const barH = (point.n / peak) * ph;
    const x = left + i * slot + (slot - barW) / 2;
    const y = top + ph - barH;
    ctx.fillStyle = i === hover ? CHART_COLORS[2] : CHART_COLORS[0];
    ctx.fillRect(x, y, barW, barH);
  }

  if (hover >= 0 && hover < points.length) {
    const x = left + (hover + 0.5) * slot;
    ctx.strokeStyle = text;
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x + 0.5, top);
    ctx.lineTo(x + 0.5, top + ph);
    ctx.stroke();
    ctx.globalAlpha = 1;
  }

  const hourly = dailyIsHourly();
  const labelWidth = hourly ? 100 : 64;
  const labelCount = Math.max(
    1,
    Math.min(points.length, Math.floor(pw / labelWidth) + 1),
  );
  ctx.fillStyle = text;
  ctx.globalAlpha = 0.7;
  ctx.textBaseline = "alphabetic";
  for (let k = 0; k < labelCount; k += 1) {
    const index = labelCount === 1
      ? 0
      : Math.round(((points.length - 1) * k) / (labelCount - 1));
    let align = "center";
    let x = left + (index + 0.5) * slot;
    if (labelCount > 1 && k === 0) {
      align = "left";
      x = left;
    } else if (labelCount > 1 && k === labelCount - 1) {
      align = "right";
      x = left + pw;
    }
    ctx.textAlign = align;
    const label = hourly
      ? dailyHourLabel(points[index].h)
      : dailyDateLabel(points[index].day);
    ctx.fillText(label, x, h - 9);
  }
  ctx.globalAlpha = 1;

  dailyGeom = { left, top, pw, ph, points, slot, barW, hover };
}

function scheduleDailyRender() {
  if (dailyRenderPending) {
    return;
  }
  dailyRenderPending = true;
  requestAnimationFrame(() => {
    dailyRenderPending = false;
    if (currentView === "daily") {
      drawDailyChart();
    }
  });
}

function dailyIndexAt(clientX) {
  if (!dailyGeom) {
    return -1;
  }
  const rect = dailyChart.getBoundingClientRect();
  const x = clientX - rect.left;
  if (x < dailyGeom.left || x > dailyGeom.left + dailyGeom.pw) {
    return -1;
  }
  const index = Math.floor((x - dailyGeom.left) / dailyGeom.slot);
  return index >= 0 && index < dailyGeom.points.length ? index : -1;
}

function showDailyTip(index, clientX, clientY) {
  if (!dailyGeom || index < 0 || index >= dailyGeom.points.length) {
    dailyTip.hidden = true;
    return;
  }
  const point = dailyGeom.points[index];
  const hourly = dailyIsHourly();
  const label = hourly
    ? dailyHourLabel(point.h, true)
    : dailyDateLabel(point.day, true);
  dailyTip.textContent =
    `${label} — ${plural(point.n, "new server")}`;
  dailyTip.hidden = false;
  const rect = dailyChart.parentElement.getBoundingClientRect();
  const width = dailyTip.offsetWidth || 160;
  const x = Math.max(4, Math.min(rect.width - width - 4,
                                  clientX - rect.left + 10));
  const y = Math.max(4, clientY - rect.top - 28);
  dailyTip.style.left = `${x}px`;
  dailyTip.style.top = `${y}px`;
}

function renderDaily() {
  if (!dailyData) {
    return;
  }
  const hourly = dailyIsHourly();
  const bucketHours = dailyBucketHours();
  let title = "NEW SERVERS FOUND PER DAY";
  let aria = "New servers found per day";
  if (hourly) {
    if (bucketHours) {
      title = `NEW SERVERS FOUND PER ${bucketHours} HOURS`;
      aria = `New servers found per ${bucketHours} hours`;
    } else {
      title = "NEW SERVERS FOUND PER HOUR";
      aria = "New servers found per hour";
    }
  }
  dailyTitle.textContent = title;
  dailyChart.setAttribute("aria-label", aria);
  drawDailyChart();
}

function setDailyStatus(prefix = "") {
  if (!dailyData) {
    return;
  }
  const hourly = dailyIsHourly();
  const points = hourly ? dailyData.hourly : dailyData.points;
  if (!points.length) {
    setStatus(`${prefix}No newly discovered servers recorded.`);
    return;
  }
  let total = 0;
  let active = 0;
  for (const point of points) {
    total += point.n;
    if (point.n > 0) {
      active += 1;
    }
  }
  const unit = hourly ? "hour" : "day";
  const range = hourly
    ? `${dailyHourLabel(points[0].h, true)} – ` +
      `${dailyHourLabel(points[points.length - 1].h, true)}`
    : `${dailyDateLabel(points[0].day, true)} – ` +
      `${dailyDateLabel(points[points.length - 1].day, true)}`;
  setStatus(`${prefix}${plural(total, "server")} discovered across ` +
            `${plural(active, unit)} | ${range}`);
}

function loadDaily(prefix = "") {
  if (!mc) {
    return;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(mc.dailyNew());
  } catch (error) {
    parsed = null;
  }
  if (!parsed || !Array.isArray(parsed.hours)) {
    parsed = { hours: [] };
  }
  dailyData = {
    points: buildDailyPoints(parsed.hours),
    hourly: buildHourlyPoints(parsed.hours),
  };
  dailyTip.hidden = true;
  if (dailyGeom) {
    dailyGeom.hover = -1;
  }
  renderDaily();
  setDailyStatus(prefix);
}

if (dailyModeSelect) {
  dailyModeSelect.addEventListener("change", () => {
    dailyMode = dailyModeSelect.value;
    dailyTip.hidden = true;
    if (dailyGeom) {
      dailyGeom.hover = -1;
    }
    renderDaily();
    setDailyStatus("");
  });
}

// -------------------------------------------------------------- online graph

function buildOnlinePoints(points) {
  if (!Array.isArray(points)) {
    return [];
  }
  const byTime = new Map();
  for (const raw of points) {
    const t = Number(raw.t) || 0;
    if (t <= 0) {
      continue;
    }
    byTime.set(t, {
      t,
      online: Math.max(0, Number(raw.o) || 0),
      total: Math.max(0, Number(raw.n) || 0),
    });
  }
  return Array.from(byTime.values()).sort((a, b) => a.t - b.t);
}

function onlineFullRange() {
  return pointsTimeRange((onlineData && onlineData.points) || []);
}

function resetOnlineView() {
  resetViewRange(onlineRange, onlineFullRange());
  if (onlineResetZoom) {
    onlineResetZoom.hidden = true;
  }
  scheduleOnlineRender();
}

function onlineZoom(deltaY, x, width, left, right) {
  zoomViewRange(onlineRange, onlineFullRange(), deltaY, x, width, left, right);
  if (onlineResetZoom) {
    onlineResetZoom.hidden = !onlineRange.zoomed;
  }
  scheduleOnlineRender();
}

function onlinePan(dx, width, left, right) {
  panViewRange(onlineRange, onlineFullRange(), dx, width, left, right);
  if (onlineResetZoom) {
    onlineResetZoom.hidden = !onlineRange.zoomed;
  }
  scheduleOnlineRender();
}

function drawOnlineChart() {
  const points = (onlineData && onlineData.points) || [];
  if (!points.length) {
    onlineGeom = null;
    onlineChart.hidden = true;
    onlineEmpty.hidden = false;
    onlineEmpty.textContent = "No hourly online samples recorded yet.";
    return;
  }
  onlineChart.hidden = false;
  onlineEmpty.hidden = true;
  if (onlineResetZoom) {
    onlineResetZoom.hidden = !onlineRange.zoomed;
  }
  if (onlineTitle) {
    onlineTitle.textContent = "SERVERS ONLINE PER HOUR";
  }
  const full = onlineFullRange();
  const [t0, t1] = currentViewRange(onlineRange, full);
  const hover = onlineGeom ? onlineGeom.hover : -1;
  onlineGeom = drawLineChart({
    canvas: onlineChart,
    height: 320,
    points: points.map((point) => ({ ...point, value: point.online })),
    t0,
    t1,
    left: 64,
    right: 14,
    top: 18,
    bottom: 30,
    color: CHART_COLORS[0],
    hover,
    emptyText: "No samples in this zoom window",
  });
}

function scheduleOnlineRender() {
  if (onlineRenderPending) {
    return;
  }
  onlineRenderPending = true;
  requestAnimationFrame(() => {
    onlineRenderPending = false;
    if (currentView === "online") {
      drawOnlineChart();
    }
  });
}

function showOnlineTip(index, clientX, clientY) {
  if (!onlineGeom || index < 0 || index >= onlineGeom.visible.length) {
    onlineTip.hidden = true;
    return;
  }
  const point = onlineGeom.visible[index];
  onlineTip.textContent =
    `${chartTime(point.t)} — ${point.online.toLocaleString()} online` +
    (point.total ? ` of ${point.total.toLocaleString()}` : "");
  onlineTip.hidden = false;
  const rect = onlineChart.parentElement.getBoundingClientRect();
  const width = onlineTip.offsetWidth || 180;
  const x = Math.max(4, Math.min(rect.width - width - 4,
                                  clientX - rect.left + 10));
  const y = Math.max(4, clientY - rect.top - 28);
  onlineTip.style.left = `${x}px`;
  onlineTip.style.top = `${y}px`;
}

function renderOnline() {
  if (!onlineData) {
    return;
  }
  drawOnlineChart();
}

function loadOnline(prefix = "") {
  if (!mc) {
    return;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(mc.onlineHistory());
  } catch (error) {
    parsed = null;
  }
  if (!parsed || !Array.isArray(parsed.points)) {
    parsed = { points: [] };
  }
  const points = buildOnlinePoints(parsed.points);
  onlineData = { points };
  resetViewRange(onlineRange, pointsTimeRange(points));
  onlineTip.hidden = true;
  if (onlineResetZoom) {
    onlineResetZoom.hidden = true;
  }
  renderOnline();
  if (!points.length) {
    setStatus(`${prefix}No hourly online samples recorded yet.`);
    return;
  }
  const latest = points[points.length - 1];
  setStatus(`${prefix}${latest.online.toLocaleString()} / ` +
            `${latest.total.toLocaleString()} online | ` +
            `${chartTime(points[0].t)} – ${chartTime(latest.t)}`);
}

// ------------------------------------------------------------- version pie

const VERSION_MAX_SLICES = 15;
// Original pastel palette extended to 48 colors. The slot order is arranged
// so the real DB's current Version Graph ranking maps to the original palette
// order (26.3 = light blue, 1.21.1 = green, ...), while each label's color is
// selected by a fixed hash rather than by its current rank. New versions
// therefore hash to unused slots and get their own colors.
const VERSION_PRIMARY_COLORS = [
  "#e6b85c", "#8e7cc3", "#e07b8f", "#6aa84f",
  "#d17b5e", "#7f9c63", "#c98b5e", "#f0a35e",
  "#9fc5e8", "#8c6bb1", "#d9a5b3", "#7fb3a6",
  "#b0a160", "#8bc6be", "#c2a070", "#93c47d",
  "#76a5af", "#cc75be", "#b45f5f", "#b2ce92",
  "#8895bf", "#c36965", "#8dc9a1", "#d98cc4",
  "#6fa8dc", "#aa70cd", "#c2bb70", "#b4a7d6",
  "#8bb9c6", "#c27ba0", "#c3d36c", "#cc75a1",
  "#9ece92", "#8c88bf", "#c38865", "#8dc9b5",
  "#c970cd", "#adc270", "#8ba6c6", "#cc7584",
  "#5f9ea0", "#92ce9a", "#d6a33a", "#9f88bf",
  "#c3a865", "#8fb8e8", "#8dc9c9", "#cd70b1",
];
const VERSION_EXTRA_COLORS = [];
const VERSION_COLORS = [
  ...VERSION_PRIMARY_COLORS,
  ...VERSION_EXTRA_COLORS,
];
const VERSION_PRIMARY_COUNT = VERSION_PRIMARY_COLORS.length;
const VERSION_HASH_SEED = 665538694;

function versionHash(key) {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i += 1) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  hash = Math.imul(hash ^ (hash >>> 16), 2246822507);
  hash = Math.imul(hash ^ (hash >>> 13), 3266489909);
  return (((hash ^ (hash >>> 16)) ^ VERSION_HASH_SEED) >>> 0);
}

// Version labels get stable colors from the curated palette.  Collisions in
// the current pie/history label set are resolved deterministically in label
// order so every displayed version keeps a distinct color without making
// colors depend on rank/count order.
function buildVersionColorMap(labels) {
  const unique = new Set();
  for (const raw of labels) {
    const label = String(raw ?? "");
    if (label && label !== "Other") {
      unique.add(label);
    }
  }
  const ordered = Array.from(unique).sort(
    (a, b) => (a < b ? -1 : a > b ? 1 : 0),
  );
  const used = new Set();
  const map = new Map();
  for (const label of ordered) {
    const hash = versionHash(label);
    let index = -1;
    const primaryStart = hash % VERSION_PRIMARY_COUNT;
    for (let step = 0; step < VERSION_PRIMARY_COUNT; step += 1) {
      const candidate = (primaryStart + step) % VERSION_PRIMARY_COUNT;
      if (!used.has(candidate)) {
        index = candidate;
        break;
      }
    }
    if (index < 0 && VERSION_EXTRA_COLORS.length) {
      const extraStart = hash % VERSION_EXTRA_COLORS.length;
      for (let step = 0; step < VERSION_EXTRA_COLORS.length; step += 1) {
        const candidate = VERSION_PRIMARY_COUNT +
          ((extraStart + step) % VERSION_EXTRA_COLORS.length);
        if (!used.has(candidate)) {
          index = candidate;
          break;
        }
      }
    }
    if (index < 0) {
      index = primaryStart;
    }
    used.add(index);
    map.set(label, VERSION_COLORS[index]);
  }
  return map;
}

function versionColor(label) {
  if (label === "Other") {
    return "#9e9e9e";
  }
  const key = String(label ?? "");
  if (versionColorMap.has(key)) {
    return versionColorMap.get(key);
  }
  return VERSION_COLORS[versionHash(key) % VERSION_PRIMARY_COUNT];
}

function cleanVersionLabel(raw) {
  return String(raw || "")
    .replace(/§./g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
}

function versionTokens(text) {
  const tokens = [];
  const re = /(^|[^\d.])((?:1\.\d+(?:\.\d+)?|\d{2}\.\d+(?:\.\d+)?))(?![\d.]|x\b)/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    tokens.push({
      value: match[2],
      index: match.index + match[1].length,
    });
  }
  return tokens;
}

function normalizeVersionNumber(value) {
  const parts = String(value).split(".").map(
    (part) => String(parseInt(part, 10)),
  );
  while (parts.length > 2 && parts[parts.length - 1] === "0") {
    parts.pop();
  }
  return parts.join(".");
}

function versionBase(raw) {
  const text = cleanVersionLabel(raw);
  const tokens = versionTokens(text);
  if (!tokens.length) {
    return "";
  }
  const marker = /\b(?:snapshots?|pre[-\s]?releases?|pre[-\s]?\d+|rc[-\s]?\d*)\b/i.exec(text);
  let chosen;
  if (marker) {
    const before = tokens.filter((token) => token.index < marker.index);
    chosen = (before.length
      ? before[before.length - 1]
      : tokens[tokens.length - 1]).value;
  } else {
    chosen = tokens[tokens.length - 1].value;
  }
  return normalizeVersionNumber(chosen);
}

function versionIsPlausible(base, protocol) {
  if (!base) {
    return false;
  }
  if (protocol >= 393) {
    const parts = base.split(".").map(Number);
    if (parts[0] === 1 && parts.length > 1 && parts[1] < 13) {
      return false;
    }
  }
  return true;
}

function isNamedSnapshot(raw) {
  return /\b\d{2}w\d{2}[a-z0-9_~]*/i.test(raw);
}

function fitCanvasText(ctx, text, maxWidth) {
  if (maxWidth <= 0) {
    return "";
  }
  if (ctx.measureText(text).width <= maxWidth) {
    return text;
  }
  let cut = text.length;
  while (cut > 0 && ctx.measureText(`${text.slice(0, cut)}…`).width > maxWidth) {
    cut -= 1;
  }
  return cut > 0 ? `${text.slice(0, cut)}…` : "";
}

function buildVersionDistribution(groups) {
  const rows = [];
  for (const group of groups || []) {
    const raw = cleanVersionLabel(group.v) || "Unknown";
    const protocol = Number(group.p) || 0;
    const count = Number(group.n) || 0;
    if (count <= 0) {
      continue;
    }
    let base = versionBase(raw);
    if (base && !versionIsPlausible(base, protocol)) {
      base = "";
    }
    rows.push({
      raw,
      protocol,
      count,
      base,
      namedSnapshot: !base && isNamedSnapshot(raw),
    });
  }

  // A protocol with no parseable version string can still be named after
  // the most common release seen for that protocol.
  const protocolCounts = new Map();
  for (const row of rows) {
    if (!row.base) {
      continue;
    }
    let counts = protocolCounts.get(row.protocol);
    if (!counts) {
      counts = new Map();
      protocolCounts.set(row.protocol, counts);
    }
    counts.set(row.base, (counts.get(row.base) || 0) + row.count);
  }
  const protocolLabel = new Map();
  for (const [protocol, counts] of protocolCounts) {
    let best = "";
    let bestCount = -1;
    for (const [base, count] of counts) {
      if (count > bestCount) {
        best = base;
        bestCount = count;
      }
    }
    if (best) {
      protocolLabel.set(protocol, best);
    }
  }

  const byLabel = new Map();
  for (const row of rows) {
    let label;
    if (row.base) {
      label = row.base;
    } else if (row.namedSnapshot) {
      label = "Snapshots";
    } else if (row.protocol > 1) {
      label = protocolLabel.get(row.protocol) || `Protocol ${row.protocol}`;
    } else {
      label = "Unknown";
    }
    let category = byLabel.get(label);
    if (!category) {
      category = { label, count: 0, subs: new Map() };
      byLabel.set(label, category);
    }
    category.count += row.count;
    category.subs.set(row.raw, (category.subs.get(row.raw) || 0) + row.count);
  }

  let categories = Array.from(byLabel.values());
  categories.sort((a, b) => b.count - a.count ||
                           a.label.localeCompare(b.label));
  for (const category of categories) {
    category.subs = Array.from(category.subs.entries()).sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
    );
  }
  return limitVersionCategories(categories);
}

function limitVersionCategories(categories) {
  let list = categories.map((category) => ({
    label: category.label,
    count: category.count,
    subs: category.subs,
  }));
  let otherCategories = [];
  if (list.length > VERSION_MAX_SLICES) {
    otherCategories = list.slice(VERSION_MAX_SLICES - 1);
    const kept = list.slice(0, VERSION_MAX_SLICES - 1);
    const other = { label: "Other", count: 0, subs: new Map() };
    for (const category of otherCategories) {
      other.count += category.count;
      for (const [name, count] of category.subs) {
        other.subs.set(name, (other.subs.get(name) || 0) + count);
      }
    }
    other.subs = Array.from(other.subs.entries()).sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
    );
    kept.push(other);
    list = kept;
  }
  list.forEach((category) => {
    category.color = versionColor(category.label);
  });
  const total = list.reduce((sum, category) => sum + category.count, 0);
  return { total, categories: list, otherCategories };
}

function drawVersionPie(canvas, data, previous) {
  const hover = previous ? previous.hover : -1;
  const selected = previous ? previous.selected : -1;
  const active = hover >= 0 ? hover : selected;
  const narrow = (canvas.clientWidth || 800) < 560;
  const categories = data.categories;
  const rowHeight = narrow ? 18 : 20;
  let height;
  if (narrow) {
    const width = canvas.clientWidth || 360;
    const pieRadius = Math.min(width * 0.30, 120);
    const legendTop = pieRadius * 2 + 44;
    height = Math.ceil(Math.max(
      520,
      legendTop + categories.length * rowHeight + 12,
    ));
  } else {
    height = Math.max(420, categories.length * rowHeight + 48);
  }
  const { ctx, w, h, text } = chartSetup(canvas, height);
  const total = data.total;
  let cx;
  let cy;
  let radius;
  let legendX;
  let legendY;
  let legendWidth;
  if (narrow) {
    radius = Math.min(w * 0.30, 120);
    cx = w / 2;
    cy = radius + 20;
    legendX = 12;
    legendY = cy + radius + 24;
    legendWidth = w - 24;
  } else {
    // Keep the pie the same size when a second chart halves the canvas
    // width; only shrink it if the legend would otherwise get too narrow.
    const legendMinWidth = 230;
    const radiusByWidth = Math.max(40, (w - 76 - legendMinWidth) / 2);
    radius = Math.min(h * 0.38, radiusByWidth);
    cx = 24 + radius + 12;
    cy = h / 2;
    legendX = cx + radius + 28;
    const legendHeight = categories.length * rowHeight;
    legendY = Math.max(24, (h - legendHeight) / 2 + rowHeight / 2);
    legendWidth = w - legendX - 12;
  }

  let start = -Math.PI / 2;
  for (let i = 0; i < categories.length; i += 1) {
    const category = categories[i];
    const angle = (category.count / total) * Math.PI * 2;
    const end = start + angle;
    const mid = start + angle / 2;
    const offset = i === active ? 5 : 0;
    const ox = Math.cos(mid) * offset;
    const oy = Math.sin(mid) * offset;
    ctx.globalAlpha = active >= 0 && i !== active ? 0.45 : 1;
    ctx.beginPath();
    ctx.moveTo(cx + ox, cy + oy);
    ctx.arc(cx + ox, cy + oy, radius, start, end);
    ctx.closePath();
    ctx.fillStyle = category.color;
    ctx.fill();
    ctx.strokeStyle = "rgba(128,128,128,0.45)";
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.globalAlpha = 1;
    start = end;
  }

  ctx.font = "11px ui-monospace, monospace";
  ctx.textBaseline = "middle";
  for (let i = 0; i < categories.length; i += 1) {
    const category = categories[i];
    const y = legendY + i * rowHeight;
    if (y > h - 8) {
      break;
    }
    ctx.fillStyle = category.color;
    ctx.fillRect(legendX, y - 5, 10, 10);
    ctx.strokeStyle = "rgba(128,128,128,0.5)";
    ctx.strokeRect(legendX, y - 5, 10, 10);
    const percent = ((category.count / total) * 100).toFixed(1);
    const label = `${category.label}  ${percent}%`;
    ctx.fillStyle = text;
    ctx.globalAlpha = 0.9;
    ctx.textAlign = "left";
    ctx.fillText(fitCanvasText(ctx, label, legendWidth - 18),
                 legendX + 16, y);
    ctx.globalAlpha = 1;
  }

  return { cx, cy, radius, categories, total, hover, selected };
}

function drawVersionChart() {
  const data = versionData;
  if (!data || !data.total || !data.categories.length) {
    versionGeom = null;
    versionChart.hidden = true;
    versionOtherChart.hidden = true;
    versionOtherGeom = null;
    versionEmpty.hidden = false;
    versionEmpty.textContent = "No version data recorded yet.";
    return;
  }
  versionChart.hidden = false;
  versionEmpty.hidden = true;
  versionGeom = drawVersionPie(versionChart, data, versionGeom);
}

function drawVersionOtherChart() {
  if (!versionOtherData || !versionOtherData.total ||
      !versionOtherData.categories.length) {
    versionOtherChart.hidden = true;
    versionOtherGeom = null;
    return;
  }
  versionOtherChart.hidden = false;
  versionOtherGeom = drawVersionPie(
    versionOtherChart, versionOtherData, versionOtherGeom);
}

function scheduleVersionRender() {
  if (versionRenderPending) {
    return;
  }
  versionRenderPending = true;
  requestAnimationFrame(() => {
    versionRenderPending = false;
    if (currentView !== "versions") {
      return;
    }
    if (versionsSubView === "graph") {
      drawVersionHistoryChart();
    } else {
      drawVersionChart();
      drawVersionOtherChart();
    }
  });
}

function versionIndexAt(canvas, geom, clientX, clientY) {
  if (!geom) {
    return -1;
  }
  const rect = canvas.getBoundingClientRect();
  const dx = clientX - rect.left - geom.cx;
  const dy = clientY - rect.top - geom.cy;
  if (Math.hypot(dx, dy) > geom.radius + 6) {
    return -1;
  }
  let angle = Math.atan2(dy, dx) + Math.PI / 2;
  if (angle < 0) {
    angle += Math.PI * 2;
  }
  let accumulated = 0;
  for (let i = 0; i < geom.categories.length; i += 1) {
    const span = (geom.categories[i].count / geom.total) * Math.PI * 2;
    if (angle < accumulated + span) {
      return i;
    }
    accumulated += span;
  }
  return geom.categories.length - 1;
}

function showVersionTip(geom, index, clientX, clientY) {
  if (!geom || index < 0 || index >= geom.categories.length) {
    versionTip.hidden = true;
    return;
  }
  const category = geom.categories[index];
  const percent = ((category.count / geom.total) * 100).toFixed(1);
  const lines = [
    `${category.label} — ${percent}% (${category.count.toLocaleString()})`,
  ];
  if (category.subs.length > 1) {
    lines.push("");
    const shown = category.subs.slice(0, 6);
    for (const [name, count] of shown) {
      const subPercent = ((count / category.count) * 100).toFixed(1);
      lines.push(`${name}: ${subPercent}% (${count.toLocaleString()})`);
    }
    if (category.subs.length > shown.length) {
      lines.push(`+${category.subs.length - shown.length} more`);
    }
  } else if (category.subs.length === 1 &&
             category.subs[0][0] !== category.label) {
    lines.push("");
    lines.push(`${category.subs[0][0]}: 100.0% ` +
               `(${category.subs[0][1].toLocaleString()})`);
  }
  versionTip.textContent = lines.join("\n");
  versionTip.hidden = false;
  const rect = versionChart.parentElement.getBoundingClientRect();
  const width = versionTip.offsetWidth || 220;
  const height = versionTip.offsetHeight || 60;
  const x = Math.max(4, Math.min(rect.width - width - 4,
                                  clientX - rect.left + 12));
  const y = Math.max(4, Math.min(rect.height - height - 4,
                                  clientY - rect.top - height - 10));
  versionTip.style.left = `${x}px`;
  versionTip.style.top = `${y}px`;
}

function openVersionDetails(geom, index) {
  if (!geom || index < 0 || index >= geom.categories.length) {
    return;
  }
  const category = geom.categories[index];
  const percent = ((category.count / geom.total) * 100).toFixed(1);
  versionDetailsTitle.textContent =
    `${category.label} — ${percent}% (${category.count.toLocaleString()})`;
  versionDetailsTitle.title = versionDetailsTitle.textContent;
  versionDetailsList.replaceChildren();
  for (const [name, count] of category.subs) {
    const row = document.createElement("div");
    row.className = "versionSubRow";
    const label = document.createElement("span");
    label.className = "versionSubName";
    label.textContent = name;
    label.title = name;
    const value = document.createElement("span");
    value.className = "versionSubValue";
    value.textContent =
      `${((count / category.count) * 100).toFixed(1)}% ` +
      `(${count.toLocaleString()})`;
    row.append(label, value);
    versionDetailsList.appendChild(row);
  }
  geom.selected = index;
  geom.hover = -1;
  versionTip.hidden = true;
  versionDetails.hidden = false;
  scheduleVersionRender();
}

function closeVersionDetails() {
  versionDetails.hidden = true;
  if (versionGeom) {
    versionGeom.selected = -1;
    versionGeom.hover = -1;
  }
  if (versionOtherGeom) {
    versionOtherGeom.selected = -1;
    versionOtherGeom.hover = -1;
  }
  scheduleVersionRender();
}

function showVersionOtherPie(mainIndex) {
  if (!versionData || !versionData.otherCategories ||
      !versionData.otherCategories.length) {
    return false;
  }
  // Rebuild from the first-level Other each time so clicking the main
  // Other slice returns to the top of the drill-down.
  versionOtherData = limitVersionCategories(versionData.otherCategories);
  if (versionGeom) {
    versionGeom.selected = mainIndex;
    versionGeom.hover = -1;
  }
  versionOtherGeom = null;
  versionDetails.hidden = true;
  versionTip.hidden = true;
  versionOtherChart.hidden = false;
  scheduleVersionRender();
  return true;
}

function hideVersionOtherPie() {
  versionOtherData = null;
  versionOtherGeom = null;
  versionOtherChart.hidden = true;
  scheduleVersionRender();
}

function renderVersionPie() {
  if (!versionData) {
    return;
  }
  versionsTitle.textContent = "MINECRAFT VERSION DISTRIBUTION";
  drawVersionChart();
  drawVersionOtherChart();
}

function buildVersionHistory(parsed) {
  const rawCategories = parsed && Array.isArray(parsed.categories)
    ? parsed.categories
    : [];
  const categories = [];
  for (const raw of rawCategories) {
    const label = String(raw || "Unknown");
    categories.push({ label, color: versionColor(label) });
  }
  const rawSamples = parsed && Array.isArray(parsed.samples)
    ? parsed.samples
    : [];
  const samples = [];
  let grandTotal = 0;
  for (const raw of rawSamples) {
    const t = Number(raw.t) || 0;
    if (t <= 0 || !Array.isArray(raw.counts) || !categories.length) {
      continue;
    }
    const counts = new Array(categories.length).fill(0);
    let total = 0;
    for (let i = 0; i < categories.length; i += 1) {
      const count = Math.max(0, Number(raw.counts[i]) || 0);
      counts[i] = count;
      total += count;
    }
    if (total > 0) {
      samples.push({ t, counts, total });
      grandTotal += total;
    }
  }
  samples.sort((a, b) => a.t - b.t);
  return { samples, categories, total: grandTotal };
}

function versionHistoryFullRange() {
  return pointsTimeRange((versionHistoryData && versionHistoryData.samples) || []);
}

function resetVersionHistoryView() {
  resetViewRange(versionHistoryRange, versionHistoryFullRange());
  if (versionHistoryReset) {
    versionHistoryReset.hidden = true;
  }
  scheduleVersionRender();
}

function versionHistoryZoom(deltaY, x, width, left, right) {
  zoomViewRange(versionHistoryRange, versionHistoryFullRange(),
                deltaY, x, width, left, right);
  if (versionHistoryReset) {
    versionHistoryReset.hidden = !versionHistoryRange.zoomed;
  }
  scheduleVersionRender();
}

function versionHistoryPan(dx, width, left, right) {
  panViewRange(versionHistoryRange, versionHistoryFullRange(),
               dx, width, left, right);
  if (versionHistoryReset) {
    versionHistoryReset.hidden = !versionHistoryRange.zoomed;
  }
  scheduleVersionRender();
}

function drawVersionHistoryChart() {
  if (versionsTitle) {
    versionsTitle.textContent = "MINECRAFT VERSION HISTORY";
  }
  const data = versionHistoryData;
  if (!data || !data.samples.length || !data.categories.length) {
    versionHistoryGeom = null;
    versionHistoryChart.hidden = true;
    versionHistoryEmpty.hidden = false;
    versionHistoryEmpty.textContent =
      "No hourly version samples recorded yet.";
    if (versionHistoryLegend) {
      versionHistoryLegend.replaceChildren();
    }
    if (versionHistoryReset) {
      versionHistoryReset.hidden = true;
    }
    return;
  }
  versionHistoryChart.hidden = false;
  versionHistoryEmpty.hidden = true;
  if (versionHistoryReset) {
    versionHistoryReset.hidden = !versionHistoryRange.zoomed;
  }
  const full = versionHistoryFullRange();
  const [t0, t1] = currentViewRange(versionHistoryRange, full);
  const hover = versionHistoryGeom ? versionHistoryGeom.hover : -1;
  const series = data.categories.map((category, index) => ({
    color: category.color,
    fill: false,
    points: data.samples.map((sample) => ({
      t: sample.t,
      value: ((sample.counts[index] || 0) /
              Math.max(1, sample.total)) * 100,
    })),
  }));
  const geom = drawLineChart({
    canvas: versionHistoryChart,
    height: 360,
    series,
    t0,
    t1,
    left: 64,
    right: 14,
    top: 18,
    bottom: 30,
    hover,
    zeroBased: true,
    scaleAll: true,
    targetSteps: 7,
    minTop: 5,
    formatValue: (value) => `${Math.round(value)}%`,
    emptyText: "No samples in this zoom window",
  });
  const visible = data.samples.filter(
    (sample) => sample.t >= t0 && sample.t <= t1,
  );
  versionHistoryGeom = {
    ...geom,
    visible,
    categories: data.categories,
    hover,
  };
}

function versionHistoryIndexAt(clientX) {
  return lineChartIndexAt(versionHistoryChart, versionHistoryGeom, clientX);
}

function showVersionHistoryTip(index, clientX, clientY) {
  if (!versionHistoryGeom || index < 0 ||
      index >= versionHistoryGeom.visible.length) {
    versionHistoryTip.hidden = true;
    return;
  }
  const sample = versionHistoryGeom.visible[index];
  const lines = [chartTime(sample.t)];
  for (const { category, count } of versionHistoryOrder(
    versionHistoryGeom.categories, sample)) {
    if (!count) {
      continue;
    }
    const percent = ((count / sample.total) * 100).toFixed(1);
    lines.push(`${category.label}: ${percent}% ` +
               `(${count.toLocaleString()})`);
  }
  versionHistoryTip.textContent = lines.join("\n");
  versionHistoryTip.hidden = false;
  const rect = versionHistoryChart.parentElement.getBoundingClientRect();
  const width = versionHistoryTip.offsetWidth || 220;
  const height = versionHistoryTip.offsetHeight || 80;
  const x = Math.max(4, Math.min(rect.width - width - 4,
                                  clientX - rect.left + 12));
  const y = Math.max(4, Math.min(rect.height - height - 4,
                                  clientY - rect.top - height - 10));
  versionHistoryTip.style.left = `${x}px`;
  versionHistoryTip.style.top = `${y}px`;
}

function versionHistoryOrder(categories, sample) {
  const counts = sample && Array.isArray(sample.counts) ? sample.counts : [];
  return (categories || []).map((category, index) => ({
    category,
    index,
    count: Number(counts[index]) || 0,
  })).sort((a, b) => b.count - a.count || a.index - b.index);
}

function renderVersionHistoryLegend() {
  if (!versionHistoryLegend) {
    return;
  }
  versionHistoryLegend.replaceChildren();
  const data = versionHistoryData;
  const categories = (data && data.categories) || [];
  const samples = (data && data.samples) || [];
  const latest = samples.length ? samples[samples.length - 1] : null;
  for (const { category } of versionHistoryOrder(categories, latest)) {
    const item = document.createElement("span");
    item.className = "versionLegendItem";
    const swatch = document.createElement("span");
    swatch.className = "versionLegendSwatch";
    swatch.style.backgroundColor = category.color;
    const label = document.createElement("span");
    label.textContent = category.label;
    item.append(swatch, label);
    versionHistoryLegend.appendChild(item);
  }
}

function updateVersionsStatus(prefix = "") {
  if (versionsSubView === "graph") {
    const samples = (versionHistoryData && versionHistoryData.samples) || [];
    if (!samples.length) {
      setStatus(`${prefix}No hourly version samples recorded yet.`);
      return;
    }
    const first = samples[0];
    const last = samples[samples.length - 1];
    setStatus(`${prefix}${chartTime(first.t)} – ${chartTime(last.t)}`);
  } else if (!versionData || !versionData.total) {
    setStatus(`${prefix}No version data recorded.`);
  } else {
    setStatus(`${prefix}${plural(versionData.total, "online server")} across ` +
              `${plural(versionData.categories.length, "version group")}`);
  }
}

function applyVersionsSubView() {
  const graph = versionsSubView === "graph";
  if (versionHistoryPanel) {
    versionHistoryPanel.hidden = !graph;
  }
  if (versionPiePanel) {
    versionPiePanel.hidden = graph;
  }
  versionsGraphTab.classList.toggle("active", graph);
  versionsPieTab.classList.toggle("active", !graph);
  versionsGraphTab.setAttribute("aria-selected", String(graph));
  versionsPieTab.setAttribute("aria-selected", String(!graph));
  if (graph) {
    versionTip.hidden = true;
    versionDetails.hidden = true;
    drawVersionHistoryChart();
  } else {
    versionHistoryTip.hidden = true;
    renderVersionPie();
  }
}

function loadVersions(prefix = "") {
  if (!mc) {
    return;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(mc.versionStats());
  } catch (error) {
    parsed = null;
  }
  const groups = parsed && Array.isArray(parsed.versions)
    ? parsed.versions
    : [];
  versionData = buildVersionDistribution(groups);
  versionTip.hidden = true;
  versionDetails.hidden = true;
  if (versionGeom) {
    versionGeom.hover = -1;
    versionGeom.selected = -1;
  }
  versionOtherData = null;
  versionOtherGeom = null;
  versionOtherChart.hidden = true;

  let historyParsed = null;
  try {
    historyParsed = JSON.parse(mc.versionHistory());
  } catch (error) {
    historyParsed = null;
  }
  versionHistoryData = buildVersionHistory(historyParsed);
  const sharedLabels = [];
  for (const category of (versionData.categories || [])) {
    sharedLabels.push(category.label);
  }
  for (const category of (versionHistoryData.categories || [])) {
    sharedLabels.push(category.label);
  }
  versionColorMap = buildVersionColorMap(sharedLabels);
  for (const category of (versionData.categories || [])) {
    category.color = versionColor(category.label);
  }
  for (const category of (versionHistoryData.categories || [])) {
    category.color = versionColor(category.label);
  }
  resetViewRange(versionHistoryRange, versionHistoryFullRange());
  versionHistoryTip.hidden = true;
  versionHistoryGeom = null;
  if (versionHistoryReset) {
    versionHistoryReset.hidden = true;
  }
  renderVersionHistoryLegend();
  applyVersionsSubView();
  updateVersionsStatus(prefix);
}

function setView(view) {
  const target = view === "daily" ? "daily"
    : view === "online" ? "online"
    : view === "versions" ? "versions"
    : "table";
  if (currentView === target) {
    return;
  }
  currentView = target;
  const graph = target !== "table";
  tableView.hidden = graph;
  dailyView.hidden = target !== "daily";
  onlineView.hidden = target !== "online";
  versionsView.hidden = target !== "versions";
  tableViewTab.classList.toggle("active", target === "table");
  dailyViewTab.classList.toggle("active", target === "daily");
  onlineViewTab.classList.toggle("active", target === "online");
  versionsViewTab.classList.toggle("active", target === "versions");
  tableViewTab.setAttribute("aria-selected", String(target === "table"));
  dailyViewTab.setAttribute("aria-selected", String(target === "daily"));
  onlineViewTab.setAttribute("aria-selected", String(target === "online"));
  versionsViewTab.setAttribute("aria-selected", String(target === "versions"));
  searchInput.hidden = graph;
  copyBtn.hidden = graph;
  if (offlineToggle) {
    offlineToggle.hidden = graph;
  }
  dailyTip.hidden = true;
  onlineTip.hidden = true;
  versionTip.hidden = true;
  versionHistoryTip.hidden = true;
  versionDetails.hidden = true;
  if (versionGeom) {
    versionGeom.hover = -1;
    versionGeom.selected = -1;
  }
  versionOtherData = null;
  versionOtherGeom = null;
  versionOtherChart.hidden = true;
  if (target === "daily") {
    if (mc) {
      loadDaily();
    }
  } else if (target === "online") {
    if (mc) {
      loadOnline();
    }
  } else if (target === "versions") {
    if (mc) {
      loadVersions();
    }
  } else {
    setStatus(`${rowCount} of ${totalCount} servers`);
    scheduleRender();
  }
}

tableViewTab.addEventListener("click", () => setView("table"));
dailyViewTab.addEventListener("click", () => setView("daily"));
onlineViewTab.addEventListener("click", () => setView("online"));
versionsViewTab.addEventListener("click", () => setView("versions"));
versionsGraphTab.addEventListener("click", () => {
  if (versionsSubView === "graph") {
    return;
  }
  versionsSubView = "graph";
  applyVersionsSubView();
  updateVersionsStatus();
});
versionsPieTab.addEventListener("click", () => {
  if (versionsSubView === "pie") {
    return;
  }
  versionsSubView = "pie";
  applyVersionsSubView();
  updateVersionsStatus();
});

function inspectDailyChart(clientX, clientY) {
  if (!dailyGeom) {
    return;
  }
  const index = dailyIndexAt(clientX);
  if (index < 0) {
    if (dailyGeom.hover >= 0) {
      dailyGeom.hover = -1;
      scheduleDailyRender();
    }
    dailyTip.hidden = true;
    return;
  }
  if (index !== dailyGeom.hover) {
    dailyGeom.hover = index;
    scheduleDailyRender();
  }
  showDailyTip(index, clientX, clientY);
}

function clearDailyChartHover() {
  dailyTip.hidden = true;
  if (dailyGeom && dailyGeom.hover >= 0) {
    dailyGeom.hover = -1;
    scheduleDailyRender();
  }
}

dailyChart.addEventListener("mousemove", (event) => {
  inspectDailyChart(event.clientX, event.clientY);
});
dailyChart.addEventListener("mouseleave", clearDailyChartHover);
attachTouchHover(dailyChart, inspectDailyChart, clearDailyChartHover);

function inspectOnlineChart(clientX, clientY) {
  if (!onlineGeom) {
    return;
  }
  const index = lineChartIndexAt(onlineChart, onlineGeom, clientX);
  if (index < 0) {
    if (onlineGeom.hover >= 0) {
      onlineGeom.hover = -1;
      scheduleOnlineRender();
    }
    onlineTip.hidden = true;
    return;
  }
  if (index !== onlineGeom.hover) {
    onlineGeom.hover = index;
    scheduleOnlineRender();
  }
  showOnlineTip(index, clientX, clientY);
}

function clearOnlineChartHover() {
  onlineTip.hidden = true;
  if (onlineGeom && onlineGeom.hover >= 0) {
    onlineGeom.hover = -1;
    scheduleOnlineRender();
  }
}

onlineChart.addEventListener("mousemove", (event) => {
  if (chartDrag) {
    clearOnlineChartHover();
    return;
  }
  inspectOnlineChart(event.clientX, event.clientY);
});
onlineChart.addEventListener("mouseleave", clearOnlineChartHover);

function inspectVersionHistoryChart(clientX, clientY) {
  if (!versionHistoryGeom) {
    return;
  }
  const index = versionHistoryIndexAt(clientX);
  if (index < 0) {
    if (versionHistoryGeom.hover >= 0) {
      versionHistoryGeom.hover = -1;
      scheduleVersionRender();
    }
    versionHistoryTip.hidden = true;
    return;
  }
  if (index !== versionHistoryGeom.hover) {
    versionHistoryGeom.hover = index;
    scheduleVersionRender();
  }
  showVersionHistoryTip(index, clientX, clientY);
}

function clearVersionHistoryChartHover() {
  versionHistoryTip.hidden = true;
  if (versionHistoryGeom && versionHistoryGeom.hover >= 0) {
    versionHistoryGeom.hover = -1;
    scheduleVersionRender();
  }
}

versionHistoryChart.addEventListener("mousemove", (event) => {
  if (chartDrag) {
    clearVersionHistoryChartHover();
    return;
  }
  inspectVersionHistoryChart(event.clientX, event.clientY);
});
versionHistoryChart.addEventListener("mouseleave", clearVersionHistoryChartHover);

function inspectVersionChart(clientX, clientY) {
  if (!versionGeom) {
    return;
  }
  const index = versionIndexAt(
    versionChart, versionGeom, clientX, clientY);
  if (index < 0) {
    if (versionGeom.hover >= 0) {
      versionGeom.hover = -1;
      scheduleVersionRender();
    }
    versionTip.hidden = true;
    return;
  }
  if (index !== versionGeom.hover) {
    versionGeom.hover = index;
    scheduleVersionRender();
  }
  showVersionTip(versionGeom, index, clientX, clientY);
}

function clearVersionChartHover() {
  versionTip.hidden = true;
  if (versionGeom && versionGeom.hover >= 0) {
    versionGeom.hover = -1;
    scheduleVersionRender();
  }
}

versionChart.addEventListener("mousemove", (event) => {
  inspectVersionChart(event.clientX, event.clientY);
});
versionChart.addEventListener("mouseleave", clearVersionChartHover);
attachTouchHover(versionChart, inspectVersionChart, clearVersionChartHover);

versionChart.addEventListener("click", (event) => {
  if (!versionGeom) {
    return;
  }
  const index = versionIndexAt(
    versionChart, versionGeom, event.clientX, event.clientY);
  if (index < 0) {
    closeVersionDetails();
    hideVersionOtherPie();
    return;
  }
  const category = versionGeom.categories[index];
  if (category.label === "Other" && versionData &&
      versionData.otherCategories && versionData.otherCategories.length) {
    showVersionOtherPie(index);
  } else {
    hideVersionOtherPie();
    openVersionDetails(versionGeom, index);
  }
});

function inspectVersionOtherChart(clientX, clientY) {
  if (!versionOtherGeom) {
    return;
  }
  const index = versionIndexAt(
    versionOtherChart, versionOtherGeom, clientX, clientY);
  if (index < 0) {
    if (versionOtherGeom.hover >= 0) {
      versionOtherGeom.hover = -1;
      scheduleVersionRender();
    }
    versionTip.hidden = true;
    return;
  }
  if (index !== versionOtherGeom.hover) {
    versionOtherGeom.hover = index;
    scheduleVersionRender();
  }
  showVersionTip(versionOtherGeom, index, clientX, clientY);
}

function clearVersionOtherChartHover() {
  versionTip.hidden = true;
  if (versionOtherGeom && versionOtherGeom.hover >= 0) {
    versionOtherGeom.hover = -1;
    scheduleVersionRender();
  }
}

versionOtherChart.addEventListener("mousemove", (event) => {
  inspectVersionOtherChart(event.clientX, event.clientY);
});
versionOtherChart.addEventListener("mouseleave", clearVersionOtherChartHover);
attachTouchHover(versionOtherChart, inspectVersionOtherChart,
                 clearVersionOtherChartHover);

versionOtherChart.addEventListener("click", (event) => {
  if (!versionOtherGeom) {
    return;
  }
  const index = versionIndexAt(
    versionOtherChart, versionOtherGeom, event.clientX, event.clientY);
  if (index < 0) {
    closeVersionDetails();
    return;
  }
  const category = versionOtherGeom.categories[index];
  if (category.label === "Other" && versionOtherData &&
      versionOtherData.otherCategories &&
      versionOtherData.otherCategories.length) {
    versionOtherData = limitVersionCategories(
      versionOtherData.otherCategories);
    versionOtherGeom = null;
    versionDetails.hidden = true;
    versionTip.hidden = true;
    scheduleVersionRender();
    return;
  }
  openVersionDetails(versionOtherGeom, index);
});

versionDetailsClose.addEventListener("click", (event) => {
  event.stopPropagation();
  closeVersionDetails();
});

new ResizeObserver(() => {
  if (currentView === "daily") {
    scheduleDailyRender();
  } else if (currentView === "online") {
    scheduleOnlineRender();
  } else if (currentView === "versions") {
    scheduleVersionRender();
  }
}).observe(dailyView);

new ResizeObserver(() => {
  if (currentView === "online") {
    scheduleOnlineRender();
  }
}).observe(onlineView);

new ResizeObserver(() => {
  if (currentView === "versions") {
    scheduleVersionRender();
  }
}).observe(versionsView);

// ------------------------------------------------------------------- table

function buildHeader() {
  headerRow.replaceChildren();
  const columns = visibleColumns();
  for (let i = 0; i < columns.length; i += 1) {
    const column = columns[i];
    const cell = document.createElement("div");
    cell.className = "hcell";
    cell.dataset.key = column.key;
    cell.title = column.key;
    cell.addEventListener("click", () => sortByColumn(column.key));

    const label = document.createElement("span");
    label.className = "hlabel";
    cell.appendChild(label);

    const handle = document.createElement("span");
    handle.className = "resizer";
    handle.dataset.index = String(i);
    handle.title = "Drag to resize";
    handle.addEventListener("mousedown", beginResize);
    handle.addEventListener("click", (event) => event.stopPropagation());
    cell.appendChild(handle);

    headerRow.appendChild(cell);
  }
  updateHeader();
}

function beginResize(event) {
  if (event.button !== 0) {
    return;
  }
  event.preventDefault();
  event.stopPropagation();
  const index = Number(event.currentTarget.dataset.index);
  const columns = visibleColumns();
  if (!Number.isInteger(index) || index < 0 || index >= columns.length) {
    return;
  }
  const startX = event.clientX;
  const startWidth = columns[index].width;
  document.body.classList.add("resizing");

  function move(moveEvent) {
    const width = Math.max(
      40,
      Math.min(1200, Math.round(startWidth + moveEvent.clientX - startX)),
    );
    if (COLUMNS[index].width !== width) {
      COLUMNS[index].width = width;
      setColumns();
    }
  }

  function finish() {
    window.removeEventListener("mousemove", move);
    window.removeEventListener("mouseup", finish);
    document.body.classList.remove("resizing");
    saveWidths();
  }

  window.addEventListener("mousemove", move);
  window.addEventListener("mouseup", finish);
}

function updateHeader() {
  const primary = sortStack.length ? sortStack[sortStack.length - 1].key : "";
  for (const cell of headerRow.children) {
    const key = cell.dataset.key;
    let text = COLUMNS.find((column) => column.key === key)?.label || key;
    if (key === primary) {
      text += sortStack[sortStack.length - 1].desc ? " ▼" : " ▲";
    }
    const label = cell.querySelector(".hlabel");
    if (label) {
      label.textContent = text;
    }
    cell.classList.toggle("active", key === primary);
  }
}

function renderRows() {
  if (!mc) {
    return;
  }
  const start = Math.max(0, Math.floor(gridScroll.scrollTop / ROW_HEIGHT) - 4);
  const visible = Math.ceil(gridScroll.clientHeight / ROW_HEIGHT) + 8;
  const end = Math.min(rowCount, start + visible);
  const fragment = document.createDocumentFragment();

  for (let row = start; row < end; row += 1) {
    const element = document.createElement("div");
    element.className = "row";
    if (row % 2 === 1) {
      element.classList.add("odd");
    }
    if (selected.has(row)) {
      element.classList.add("selected");
    }
    element.dataset.row = String(row);
    element.style.top = `${row * ROW_HEIGHT}px`;
    const columns = visibleColumns();
    for (let column = 0; column < columns.length; column += 1) {
      const cell = document.createElement("div");
      cell.className = "cell";
      cell.textContent = mc.cell(row, column);
      element.appendChild(cell);
    }
    fragment.appendChild(element);
  }
  rowsEl.replaceChildren(fragment);
}

function scheduleRender() {
  if (renderPending) {
    return;
  }
  renderPending = true;
  requestAnimationFrame(() => {
    renderPending = false;
    renderRows();
  });
}

function resetView() {
  selected = new Set();
  anchorRow = -1;
  gridScroll.scrollTop = 0;
  showHelp();
  relayout();
  renderRows();
}

function selectRow(row, event) {
  if (row < 0 || row >= rowCount) {
    return;
  }
  if (event.shiftKey && anchorRow >= 0) {
    const first = Math.min(anchorRow, row);
    const last = Math.max(anchorRow, row);
    selected = new Set();
    for (let i = first; i <= last; i += 1) {
      selected.add(i);
    }
  } else if (event.ctrlKey || event.metaKey) {
    if (selected.has(row)) {
      selected.delete(row);
    } else {
      selected.add(row);
    }
    anchorRow = row;
  } else {
    selected = new Set([row]);
    anchorRow = row;
  }
  renderRows();
  if (selected.has(row)) {
    showDetail(row);
  } else {
    showHelp();
  }
}

rowsEl.addEventListener("mousedown", (event) => {
  const element = event.target.closest(".row");
  if (!element) {
    return;
  }
  event.preventDefault();
  // Tapping a row must not leave the search field focused; on mobile that
  // keeps the on-screen keyboard open over the table.
  if (document.activeElement && document.activeElement.blur) {
    document.activeElement.blur();
  }
  selectRow(Number(element.dataset.row), event);
});

gridScroll.addEventListener("scroll", scheduleRender, { passive: true });
new ResizeObserver(scheduleRender).observe(gridScroll);

// ------------------------------------------------------------- search/sort

function applySort() {
  if (!mc) {
    return;
  }
  const started = performance.now();
  if (sortStack.length) {
    const rc = mc.sort(sortSpec());
    if (rc < 0) {
      setStatus(`Sort error: ${mc.error()}`);
      return;
    }
  }
  updateHeader();
  setColumns();
  resetView();
  const millis = Math.round(performance.now() - started);
  setStatus(`${plural(rowCount, "row")} sorted by ${sortStackLabel()} in ${millis} ms`);
}

function sortByColumn(key) {
  const index = sortStack.findIndex((item) => item.key === key);
  let desc = false;
  if (index >= 0) {
    desc = !sortStack[index].desc;
    sortStack.splice(index, 1);
  }
  sortStack.push({ key, desc });
  applySort();
}

function applySearch(prefix = "") {
  if (!mc) {
    return;
  }
  const query = searchInput.value;
  const started = performance.now();
  const count = mc.apply(query, showOffline ? 1 : 0);
  if (count < 0) {
    setStatus(`Search error: ${mc.error()}`);
    return;
  }
  rowCount = count;
  totalCount = mc.total();

  if (sortStack.length) {
    const sortStarted = performance.now();
    const rc = mc.sort(sortSpec());
    if (rc < 0) {
      setStatus(`Sort error: ${mc.error()}`);
      return;
    }
    const sortMs = Math.round(performance.now() - sortStarted);
    setStatus(`${prefix}${plural(rowCount, "row")} sorted by ${sortStackLabel()} in ${sortMs} ms`);
  } else {
    const millis = Math.round(performance.now() - started);
    setStatus(`${prefix}${rowCount} of ${totalCount} servers | loaded in ${millis} ms`);
  }
  updateHeader();
  setColumns();
  resetView();
}

searchInput.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(applySearch, SEARCH_DELAY);
});

searchInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    clearTimeout(searchTimer);
    applySearch();
  }
});

// --------------------------------------------------------------- clipboard

function fallbackCopy(text) {
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.left = "-1000px";
  document.body.appendChild(area);
  area.select();
  document.execCommand("copy");
  area.remove();
}

async function copyIps() {
  if (!mc) {
    return;
  }
  const rows = Array.from(selected).sort((a, b) => a - b);
  if (rows.length === 0) {
    setStatus("Select one or more server rows first.");
    return;
  }
  const text = rows.map((row) => mc.ip(row)).join("\n");
  try {
    await navigator.clipboard.writeText(text);
  } catch (error) {
    fallbackCopy(text);
  }
  setStatus(`Copied ${plural(rows.length, "IP")}.`);
}

copyBtn.addEventListener("click", copyIps);

// ----------------------------------------------------------------- database

async function loadDatabase() {
  hideProgress();
  let compressed = false;
  try {
    const zst = await fetch(assetUrl(`servers.db.zst?ts=${Date.now()}`),
                            { cache: "no-store" });
    if (zst.ok) {
      await streamResponseToFile(
        zst, "/servers.db", "", { decompress: true, sniff: true });
      try {
        core.FS.unlink("/servers.db-wal");
      } catch (error) {
        // No stale WAL to remove.
      }
      compressed = true;
    }
  } catch (error) {
    // A corrupt/undecodable .zst must not break the viewer; use raw files.
    if (typeof console !== "undefined") {
      console.warn("compressed database unavailable; using raw DB:", error);
    }
  }
  if (!compressed) {
    const response = await fetch(assetUrl(`servers.db?ts=${Date.now()}`),
                                 { cache: "no-store" });
    if (!response.ok) {
      const detail = (await response.text().catch(() => "")).trim();
      throw new Error(`HTTP ${response.status} loading servers.db${detail ? `: ${detail}` : ""}`);
    }
    await streamResponseToFile(response, "/servers.db", "");

    // WAL mode keeps recent commits in servers.db-wal until a checkpoint.
    // Serve that existing file too; it is not a snapshot, just the live sidecar.
    const wal = await fetch(assetUrl(`servers.db-wal?ts=${Date.now()}`),
                            { cache: "no-store" });
    if (wal.ok) {
      try {
        await streamResponseToFile(wal, "/servers.db-wal", "WAL");
      } catch (error) {
        if (typeof console !== "undefined") {
          console.warn("database WAL unavailable:", error);
        }
        try {
          core.FS.unlink("/servers.db-wal");
        } catch (unlinkError) {
          // Nothing to clean up.
        }
      }
    } else {
      try {
        core.FS.unlink("/servers.db-wal");
      } catch (error) {
        // No stale WAL to remove.
      }
    }
  }

  showIndeterminateProgress("Opening database");
  await yieldToPaint();
  if (mc.open("/servers.db") !== 0) {
    throw new Error(mc.error() || "could not open database");
  }
  const count = mc.apply("", showOffline ? 1 : 0);
  if (count < 0) {
    throw new Error(mc.error() || "could not read database");
  }
  rowCount = count;
  totalCount = mc.total();
  hideProgress();
}

async function refreshDatabase() {
  if (refreshing || !core) {
    return;
  }
  refreshing = true;
  refreshBtn.disabled = true;
  refreshBtn.textContent = "Refreshing…";
  setStatus("Reloading servers.db…");
  try {
    await loadDatabase();
    // Keep the table's query/sort state current even when the daily graph
    // is the visible view.
    applySearch("Reloaded: ");
    if (currentView === "daily") {
      loadDaily("Reloaded: ");
    } else if (currentView === "online") {
      loadOnline("Reloaded: ");
    } else if (currentView === "versions") {
      loadVersions("Reloaded: ");
    }
  } catch (error) {
    setStatus(`Refresh failed: ${String(error)}`);
  } finally {
    hideProgress();
    refreshing = false;
    refreshBtn.disabled = false;
    refreshBtn.textContent = "Refresh";
  }
}

refreshBtn.addEventListener("click", refreshDatabase);

showOfflineEl.addEventListener("change", () => {
  showOffline = showOfflineEl.checked;
  buildHeader();
  setColumns();
  applySearch();
});

// -------------------------------------------------------------------- boot

document.addEventListener("keydown", (event) => {
  const key = event.key.toLowerCase();
  if ((event.ctrlKey || event.metaKey) && key === "f") {
    event.preventDefault();
    setView("table");
    searchInput.focus();
    searchInput.select();
    return;
  }
  if (event.key === "Escape" && searchInput.value.length > 0) {
    searchInput.value = "";
    applySearch();
  }
});

async function boot() {
  try {
    setStatus("Starting WebAssembly…");
    if (typeof createCore !== "function") {
      // The script tag failed or was blocked; try once more explicitly.
      await loadScript(`core.js?v=${ASSET_VERSION}-retry`);
    }
    if (typeof createCore !== "function") {
      let detail = "";
      try {
        const probe = await fetch(assetUrl(`core.js?v=${ASSET_VERSION}-probe`), { cache: "no-store" });
        const body = await probe.text();
        detail = ` — ${probe.status}, ${probe.headers.get("content-type") || "no content-type"}, ${body.length} bytes`;
      } catch (probeError) {
        detail = ` — ${String(probeError)}`;
      }
      throw new Error(
        `WebAssembly runtime failed to load (core.js${detail}). ` +
        "Make sure core.js is served as JavaScript with a 200 response.",
      );
    }
    core = await createCore({
      locateFile: (file) => assetUrl(file) + `?v=${ASSET_VERSION}`,
      print: () => {},
      printErr: () => {},
    });
    mc = {
      open: core.cwrap("mc_open", "number", ["string"]),
      close: core.cwrap("mc_close", null, []),
      apply: core.cwrap("mc_apply", "number", ["string", "number"]),
      sort: core.cwrap("mc_sort", "number", ["string"]),
      count: core.cwrap("mc_count", "number", []),
      total: core.cwrap("mc_total", "number", []),
      loadMs: core.cwrap("mc_load_ms", "number", []),
      error: core.cwrap("mc_error", "string", []),
      cell: core.cwrap("mc_cell", "string", ["number", "number"]),
      detail: core.cwrap("mc_detail", "string", ["number"]),
      history: core.cwrap("mc_history", "string", ["string"]),
      dailyNew: core.cwrap("mc_daily_new", "string", []),
      onlineHistory: core.cwrap("mc_online_history", "string", []),
      versionStats: core.cwrap("mc_version_stats", "string", []),
      versionHistory: core.cwrap("mc_version_history", "string", []),
      ip: core.cwrap("mc_ip", "string", ["number"]),
    };

    await loadDatabase();
    loadWidths();
    buildHeader();
    setColumns();
    relayout();
    showHelp();
    renderRows();
    setStatus(`${totalCount} servers | loaded in ${mc.loadMs()} ms`);
    if (currentView === "daily") {
      loadDaily();
    } else if (currentView === "online") {
      loadOnline();
    } else if (currentView === "versions") {
      loadVersions();
    }
    // Only focus the search box on devices with a real pointer. Programmatic
    // focus on a phone can raise the keyboard before the user asks for it.
    if (currentView === "table" &&
        window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
      searchInput.focus();
    }
  } catch (error) {
    hideProgress();
    setStatus(`Load failed: ${String(error)}`);
    detailEl.textContent = `Could not load the database.\n\n${String(error)}`;
  }
}

boot();
