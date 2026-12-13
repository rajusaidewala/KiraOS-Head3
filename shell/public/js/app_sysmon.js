/**
 * KiraSystemMonitor — Live Host Telemetry, Activity Cards & Process Manager
 * Target: kira-shell (KiraOS v0.1.0-alpha)
 * Pure ES Module: export function createSysMonApp(apiOrContainer, ctx)
 */

const POLL_INTERVAL_MS = 5000;
const HISTORY_LEN = 32;
const STYLE_ID = 'kira-sysmon-styles';
const RELEASE_LABEL = 'KiraOS v0.1.0-alpha';

const CORE_DAEMONS = Object.freeze([
  'kira-init',
  'kira-compositor',
  'kira-run',
  'kira-ai',
  'kira-pkg',
]);

// Zero fake telemetry: live endpoints supply all host metrics and processes.

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function finiteNum(value, fallback) {
  if (value === null || value === undefined || value === '') return fallback;
  const num = Number(value);
  return Number.isFinite(num) ? num : fallback;
}

function clamp(n, min, max) {
  const num = finiteNum(n, min);
  return Math.min(max, Math.max(min, num));
}

function formatTime(date) {
  const d = date instanceof Date && Number.isFinite(date.getTime()) ? date : new Date();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function injectStyles() {
  if (typeof document === 'undefined' || !document.head || document.getElementById(STYLE_ID)) return;
  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
.kira-sysmon {
  --sm-bg: var(--glass-surface, rgba(16, 20, 32, 0.86));
  --sm-card: rgba(255, 255, 255, 0.055);
  --sm-card-hover: rgba(255, 255, 255, 0.095);
  --sm-track: rgba(6, 10, 20, 0.42);
  --sm-sticky-bg: rgba(16, 21, 36, 0.94);
  --sm-border: var(--glass-border, rgba(226, 232, 240, 0.16));
  --sm-border-subtle: rgba(226, 232, 240, 0.10);
  --sm-specular: inset 0 1px 0 rgba(255, 255, 255, 0.14);
  --sm-text: var(--text-primary, #f8fafc);
  --sm-muted: var(--text-secondary, #cbd5e1);
  --sm-dim: var(--text-muted, #94a3b8);
  --sm-accent: var(--kira-accent-text, var(--accent, #38bdf8));
  --sm-accent-soft: color-mix(in srgb, var(--sm-accent) 16%, transparent);
  --sm-accent-border: color-mix(in srgb, var(--sm-accent) 38%, transparent);
  --sm-violet: #a78bfa;
  --sm-emerald: #34d399;
  --sm-amber: #fbbf24;
  --sm-rose: #fb7185;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 12px 10px;
  height: 100%;
  min-height: 0;
  width: 100%;
  box-sizing: border-box;
  overflow-y: auto;
  overflow-x: hidden;
  color: var(--sm-text);
  background:
    radial-gradient(ellipse 68% 48% at 92% 0%, color-mix(in srgb, var(--sm-accent) 11%, transparent), transparent 62%),
    radial-gradient(ellipse 60% 44% at 8% 100%, rgba(167, 139, 250, 0.08), transparent 64%),
    var(--sm-bg);
  backdrop-filter: blur(24px) saturate(180%);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  font-family: var(--font-sans, 'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Display', system-ui, sans-serif);
  font-size: 12.5px;
  line-height: 1.4;
  -webkit-font-smoothing: antialiased;
  font-variant-numeric: tabular-nums;
  font-feature-settings: "tnum" 1, "lnum" 1;
}

.kira-sysmon *,
.kira-sysmon *::before,
.kira-sysmon *::after {
  box-sizing: border-box;
}

/* Light Theme — WCAG AA high contrast */
:root[data-theme="light"] .kira-sysmon,
:root[data-theme="daylight"] .kira-sysmon {
  --sm-bg: var(--glass-surface, rgba(246, 249, 254, 0.92));
  --sm-card: rgba(255, 255, 255, 0.88);
  --sm-card-hover: rgba(255, 255, 255, 0.98);
  --sm-track: rgba(15, 23, 42, 0.06);
  --sm-sticky-bg: rgba(241, 245, 249, 0.96);
  --sm-border: rgba(15, 23, 42, 0.14);
  --sm-border-subtle: rgba(15, 23, 42, 0.08);
  --sm-specular: inset 0 1px 0 rgba(255, 255, 255, 0.94);
  --sm-text: var(--text-primary, #0f172a);
  --sm-muted: var(--text-secondary, #334155);
  --sm-dim: var(--text-muted, #475569);
  --sm-accent: var(--kira-accent-text, var(--accent, #1d4ed8));
  --sm-violet: #6d28d9;
  --sm-emerald: #047857;
  --sm-amber: #b45309;
  --sm-rose: #be123c;
  background: var(--sm-bg);
}

/* OLED Theme — True black surface with crisp borders */
:root[data-theme="oled"] .kira-sysmon {
  --sm-bg: #000000;
  --sm-card: #090b10;
  --sm-card-hover: #121622;
  --sm-track: #030407;
  --sm-sticky-bg: #07090e;
  --sm-border: rgba(255, 255, 255, 0.18);
  --sm-border-subtle: rgba(255, 255, 255, 0.11);
  --sm-specular: inset 0 1px 0 rgba(255, 255, 255, 0.12);
  --sm-text: #ffffff;
  --sm-muted: #d1d5db;
  --sm-dim: #9ca3af;
  --sm-accent: var(--kira-accent-text, var(--accent, #22d3ee));
  --sm-violet: #c4b5fd;
  --sm-emerald: #34d399;
  --sm-amber: #fbbf24;
  --sm-rose: #fb7185;
  background: #000000;
}

/* Eco-2G Zero-Blur / Fast Graphics */
:root[data-perf="fast"] .kira-sysmon,
:root[data-eco="on"] .kira-sysmon,
:root[data-glass-blur="off"] .kira-sysmon {
  backdrop-filter: none;
  -webkit-backdrop-filter: none;
  background: var(--sm-bg);
}

:root[data-perf="fast"] .ksm-table thead th,
:root[data-eco="on"] .ksm-table thead th,
:root[data-glass-blur="off"] .ksm-table thead th {
  backdrop-filter: none;
  -webkit-backdrop-filter: none;
}

/* Header */
.ksm-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  flex-shrink: 0;
}

.ksm-brand {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.ksm-logo {
  width: 26px;
  height: 26px;
  border-radius: 7px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--sm-accent-soft);
  border: 1px solid var(--sm-accent-border);
  box-shadow: var(--sm-specular);
  color: var(--sm-accent);
  flex-shrink: 0;
}

.ksm-title-wrap {
  display: flex;
  align-items: baseline;
  gap: 7px;
  flex-wrap: wrap;
  min-width: 0;
}

.ksm-title {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--sm-text);
}

.ksm-version-pill {
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--sm-accent-soft);
  border: 1px solid var(--sm-accent-border);
  color: var(--sm-accent);
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  white-space: nowrap;
}

.ksm-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.ksm-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2.5px 8px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
  font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  color: var(--sm-muted);
  white-space: nowrap;
}

.ksm-pill.is-ok {
  background: color-mix(in srgb, var(--sm-emerald) 14%, transparent);
  border-color: color-mix(in srgb, var(--sm-emerald) 38%, transparent);
  color: var(--sm-emerald);
}

.ksm-pill.is-warn {
  background: color-mix(in srgb, var(--sm-amber) 14%, transparent);
  border-color: color-mix(in srgb, var(--sm-amber) 38%, transparent);
  color: var(--sm-amber);
}

.ksm-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  flex-shrink: 0;
}

.ksm-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3.5px 9px;
  border-radius: 8px;
  border: 1px solid var(--sm-border);
  background: var(--sm-card);
  box-shadow: var(--sm-specular);
  color: var(--sm-text);
  font-family: inherit;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background 140ms ease, border-color 140ms ease, transform 100ms ease;
}

.ksm-btn:hover:not(:disabled) {
  background: var(--sm-card-hover);
  border-color: var(--sm-accent-border);
}

.ksm-btn:active:not(:disabled) {
  transform: scale(0.98);
}

.ksm-btn:disabled {
  opacity: 0.55;
  cursor: wait;
}

.ksm-btn.is-spinning svg {
  animation: ksmSpin 750ms linear infinite;
}

@keyframes ksmSpin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

/* 4-Card Activity Monitor Grid (CPU / Memory / GPU-Vulkan / Thermal-Battery) */
.ksm-spark-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 7px;
  flex-shrink: 0;
}

.ksm-spark-card {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  padding: 6px 9px;
  border-radius: 11px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  box-shadow: var(--sm-specular);
  transition: border-color 150ms ease, background 150ms ease;
}

.ksm-spark-card:hover {
  background: var(--sm-card-hover);
  border-color: var(--sm-accent-border);
}

.ksm-spark-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 6px;
  min-width: 0;
}

.ksm-spark-head-text {
  min-width: 0;
  flex: 1 1 auto;
}

.ksm-spark-label {
  font-size: 9.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--sm-muted);
  line-height: 1.2;
}

.ksm-spark-val {
  font-size: 15px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--sm-text);
  line-height: 1.14;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ksm-spark-val.is-compact {
  font-size: 13.5px;
  margin-top: 2px;
}

.ksm-spark-badge {
  font-size: 9.5px;
  font-weight: 700;
  padding: 1.5px 6.5px;
  border-radius: 999px;
  font-family: var(--font-mono, ui-monospace, monospace);
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
  color: var(--sm-muted);
  white-space: nowrap;
  flex-shrink: 0;
}

.ksm-spark-badge.is-ok {
  background: color-mix(in srgb, var(--sm-emerald) 14%, transparent);
  border-color: color-mix(in srgb, var(--sm-emerald) 36%, transparent);
  color: var(--sm-emerald);
}

.ksm-spark-badge.is-warn {
  background: color-mix(in srgb, var(--sm-amber) 16%, transparent);
  border-color: color-mix(in srgb, var(--sm-amber) 38%, transparent);
  color: var(--sm-amber);
}

.ksm-spark-badge.is-hot {
  background: color-mix(in srgb, var(--sm-rose) 16%, transparent);
  border-color: color-mix(in srgb, var(--sm-rose) 38%, transparent);
  color: var(--sm-rose);
}

.ksm-spark-svg-wrap {
  width: 100%;
  height: 24px;
  border-radius: 7px;
  overflow: hidden;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
}

.ksm-spark-svg {
  width: 100%;
  height: 100%;
  display: block;
}

.ksm-meter-stack {
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 3px;
  height: 24px;
  padding: 0 2px;
}

.ksm-meter-row {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 9.5px;
  color: var(--sm-muted);
}

.ksm-meter-key {
  width: 30px;
  flex-shrink: 0;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.ksm-meter-bar {
  flex: 1 1 auto;
  height: 6px;
  border-radius: 999px;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
  overflow: hidden;
}

.ksm-meter-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 220ms ease;
}

.ksm-meter-fill.is-thermal { background: var(--sm-amber); }
.ksm-meter-fill.is-thermal.is-cool { background: var(--sm-accent); }
.ksm-meter-fill.is-thermal.is-hot { background: var(--sm-rose); }
.ksm-meter-fill.is-battery { background: var(--sm-emerald); }

.ksm-meter-num {
  width: 30px;
  text-align: right;
  font-family: var(--font-mono, ui-monospace, monospace);
  color: var(--sm-text);
  font-weight: 600;
  flex-shrink: 0;
}

.ksm-spark-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 10px;
  line-height: 1.2;
  color: var(--sm-muted);
  min-width: 0;
}

.ksm-spark-foot > span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Live Daemons Strip */
.ksm-daemons-panel {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 5px 9px;
  border-radius: 11px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  box-shadow: var(--sm-specular);
  flex-shrink: 0;
}

.ksm-daemons-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.ksm-daemons-title {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--sm-muted);
}

.ksm-daemons-hint {
  font-size: 10px;
  color: var(--sm-dim);
}

.ksm-daemons-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(132px, 1fr));
  gap: 6px;
}

.ksm-daemon-card {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  padding: 4px 6px;
  border-radius: 8px;
  border: 1px solid var(--sm-border-subtle);
  background: var(--sm-track);
  color: var(--sm-text);
  text-align: left;
  font-family: inherit;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease;
}

.ksm-daemon-card:hover {
  border-color: var(--sm-accent-border);
  background: var(--sm-card-hover);
}

.ksm-daemon-card.is-selected {
  border-color: var(--sm-accent);
  background: var(--sm-accent-soft);
}

.ksm-daemon-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 5px;
  min-width: 0;
}

.ksm-daemon-name {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  flex: 1;
  font-size: 10.2px;
  font-weight: 700;
  font-family: var(--font-mono, ui-monospace, monospace);
  color: var(--sm-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ksm-daemon-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}

.ksm-daemon-dot.is-running { background: var(--sm-emerald); }
.ksm-daemon-dot.is-sleeping { background: var(--sm-accent); }
.ksm-daemon-dot.is-stopped { background: var(--sm-rose); }

.ksm-daemon-pid {
  font-size: 9.5px;
  font-family: var(--font-mono, ui-monospace, monospace);
  color: var(--sm-dim);
  flex-shrink: 0;
}

.ksm-daemon-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 10px;
  color: var(--sm-muted);
  font-family: var(--font-mono, ui-monospace, monospace);
}

/* Host Summary Bar */
.ksm-meta-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 4px 10px;
  border-radius: 9px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border-subtle);
  font-size: 10.5px;
  line-height: 1.25;
  color: var(--sm-muted);
  flex-shrink: 0;
}

.ksm-meta-items {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.ksm-meta-item strong {
  color: var(--sm-text);
  font-weight: 600;
}

/* Process Table Panel */
.ksm-proc-panel {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 160px;
  border-radius: 11px;
  background: var(--sm-card);
  border: 1px solid var(--sm-border);
  box-shadow: var(--sm-specular);
  overflow: hidden;
}

.ksm-proc-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding: 5px 10px;
  border-bottom: 1px solid var(--sm-border-subtle);
}

.ksm-proc-left {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.ksm-proc-heading {
  margin: 0;
  font-size: 12px;
  font-weight: 700;
  color: var(--sm-text);
}

.ksm-filter-pills {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 2px;
  border-radius: 8px;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
}

.ksm-filter-btn {
  border: none;
  background: transparent;
  color: var(--sm-muted);
  font-family: inherit;
  font-size: 10.5px;
  font-weight: 600;
  padding: 3px 8px;
  border-radius: 6px;
  cursor: pointer;
  transition: background 120ms ease, color 120ms ease;
}

.ksm-filter-btn:hover {
  color: var(--sm-text);
}

.ksm-filter-btn.is-active {
  background: var(--sm-accent-soft);
  color: var(--sm-text);
  box-shadow: var(--sm-specular);
}

.ksm-search {
  width: 175px;
  max-width: 100%;
  padding: 4.5px 9px;
  border-radius: 8px;
  border: 1px solid var(--sm-border);
  background: var(--sm-track);
  color: var(--sm-text);
  font-family: inherit;
  font-size: 11.5px;
  outline: none;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}

.ksm-search:focus {
  border-color: var(--sm-accent);
  box-shadow: 0 0 0 2px var(--sm-accent-soft);
}

.ksm-search::placeholder {
  color: var(--sm-dim);
}

.ksm-table-scroll {
  flex: 1 1 auto;
  overflow: auto;
  min-height: 0;
  padding-bottom: 6px;
}

.ksm-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11px;
}

.ksm-table thead th {
  position: sticky;
  top: 0;
  z-index: 1;
  text-align: left;
  padding: 5px 10px;
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.055em;
  color: var(--sm-muted);
  background: var(--sm-sticky-bg);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--sm-border-subtle);
  cursor: pointer;
  user-select: none;
  white-space: nowrap;
}

.ksm-table thead th:hover {
  color: var(--sm-text);
}

.ksm-table thead th.is-num,
.ksm-table tbody td.is-num {
  text-align: right;
  font-family: var(--font-mono, ui-monospace, monospace);
  letter-spacing: -0.01em;
}

.ksm-sort-arrow {
  display: inline-block;
  margin-left: 4px;
  color: var(--sm-accent);
}

.ksm-table tbody tr {
  border-bottom: 1px solid var(--sm-border-subtle);
  transition: background 110ms ease;
}

.ksm-table tbody tr:last-child {
  border-bottom: none;
}

.ksm-table tbody tr:hover {
  background: var(--sm-card-hover);
}

.ksm-table tbody td {
  padding: 4.5px 10px;
  vertical-align: middle;
  color: var(--sm-text);
  white-space: nowrap;
}

.ksm-proc-name {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
}

.ksm-cat-tag {
  font-size: 9.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--sm-track);
  border: 1px solid var(--sm-border-subtle);
  color: var(--sm-muted);
}

.ksm-state-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1.5px 7px;
  border-radius: 999px;
  font-size: 10px;
  font-weight: 600;
  text-transform: lowercase;
}

.ksm-state-pill.is-running {
  background: color-mix(in srgb, var(--sm-emerald) 15%, transparent);
  color: var(--sm-emerald);
}

.ksm-state-pill.is-sleeping,
.ksm-state-pill.is-standby {
  background: var(--sm-accent-soft);
  color: var(--sm-accent);
}

.ksm-state-pill.is-stopped,
.ksm-state-pill.is-halted {
  background: color-mix(in srgb, var(--sm-rose) 15%, transparent);
  color: var(--sm-rose);
}

.ksm-empty {
  text-align: center;
  padding: 20px 12px;
  color: var(--sm-muted);
}
`;
  document.head.appendChild(style);
}

function buildSparklineSvg(values, { stroke, fillId, maxVal = 100 } = {}) {
  const w = 220;
  const h = 24;
  const pad = 2.5;
  const cleaned = Array.isArray(values)
    ? values.map((v) => Math.max(0, finiteNum(v, 0)))
    : [];
  const safeVals = cleaned.length >= 2 ? cleaned : [0, 0];
  const safeMax = finiteNum(maxVal, 100);
  const hi = Math.max(safeMax > 0 ? safeMax : 100, ...safeVals, 1);
  const step = (w - pad * 2) / (safeVals.length - 1);

  const pts = safeVals.map((v, i) => {
    const x = pad + i * step;
    const y = h - pad - (clamp(v, 0, hi) / hi) * (h - pad * 2);
    return [Number(x.toFixed(1)), Number(y.toFixed(1))];
  });

  const lineD = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x} ${y}`).join(' ');
  const areaD = `${lineD} L${pts[pts.length - 1][0]} ${h} L${pts[0][0]} ${h} Z`;
  const [lx, ly] = pts[pts.length - 1];

  return `
    <svg class="ksm-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="${fillId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${stroke}" stop-opacity="0.32"/>
          <stop offset="100%" stop-color="${stroke}" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      <path d="${areaD}" fill="url(#${fillId})"/>
      <path d="${lineD}" fill="none" stroke="${stroke}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="${lx}" cy="${ly}" r="2.5" fill="${stroke}"/>
    </svg>
  `;
}

async function fetchEndpointJson(api, path) {
  if (path === '/api/status' && typeof api?.status === 'function') return api.status();
  if (path === '/api/security' && typeof api?.security === 'function') return api.security();
  if (path === '/api/services' && typeof api?.services === 'function') return api.services();
  if (path === '/api/doctor' && typeof api?.doctor === 'function') return api.doctor();
  if (typeof fetch !== 'function') return null;
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function normalizeStatus(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const ramTotalRaw = finiteNum(src.ramGiB ?? src.ram_gib ?? src.memory?.total_gib, null);
  const ramTotalGiB = ramTotalRaw !== null && ramTotalRaw > 0 ? ramTotalRaw : null;
  const ramUsedRaw = finiteNum(src.ramUsedGiB ?? src.ram_used_gib ?? src.memory?.used_gib, null);
  const cpuCoresRaw = finiteNum(src.cpuCores ?? src.cpus ?? src.cpu_cores, null);
  const icds = Array.isArray(src.icds) ? src.icds : Array.isArray(src.vulkan?.icds) ? src.vulkan.icds : [];
  const preferredIcd = icds.find((i) => i?.preferred)?.name || icds[0]?.name || src.vulkanPreferred || null;
  const vkCountRaw = icds.length > 0 ? icds.length : finiteNum(src.vulkanCount, null);
  const cpuLoadRaw = finiteNum(src.cpuLoadPct ?? src.cpu_load_pct ?? src.cpu?.load_pct, null);
  const gpuLoadRaw = finiteNum(src.gpuLoadPct ?? src.gpu?.load_pct ?? src.vulkan?.load_pct, null);
  const cpuTempRaw = finiteNum(src.thermal?.cpu_c ?? src.cpuTempC ?? src.tempC, null);
  const batteryRaw = finiteNum(src.battery?.percent ?? src.batteryPct, null);
  const psiCpuRaw = finiteNum(src.psi?.cpu?.some10 ?? src.psiCpuSome10, null);
  const psiMemRaw = finiteNum(src.psi?.memory?.some10 ?? src.psiMemSome10, null);
  const psiIoRaw = finiteNum(src.psi?.io?.some10 ?? src.psiIoSome10, null);

  return {
    kernel: typeof (src.kernel || src.uname) === 'string' && String(src.kernel || src.uname).trim()
      ? String(src.kernel || src.uname).trim()
      : '—',
    arch: typeof src.arch === 'string' && src.arch.trim() ? src.arch.trim() : '—',
    cpuCores: cpuCoresRaw !== null && cpuCoresRaw >= 1 ? Math.round(cpuCoresRaw) : null,
    ramTotalGiB,
    ramUsedGiB: ramUsedRaw !== null ? (ramTotalGiB !== null ? clamp(ramUsedRaw, 0, ramTotalGiB) : Math.max(0, ramUsedRaw)) : null,
    cpuLoadPct: cpuLoadRaw !== null ? clamp(cpuLoadRaw, 0, 100) : null,
    gpuLoadPct: gpuLoadRaw !== null ? clamp(gpuLoadRaw, 0, 100) : null,
    cpuTempC: cpuTempRaw !== null ? clamp(cpuTempRaw, 0, 125) : null,
    batteryPct: batteryRaw !== null ? clamp(batteryRaw, 0, 100) : null,
    powerSource: typeof (src.battery?.source || src.powerSource) === 'string' && String(src.battery?.source || src.powerSource).trim()
      ? String(src.battery?.source || src.powerSource).trim()
      : '—',
    coolingState: typeof (src.thermal?.cooling || src.coolingState) === 'string' && String(src.thermal?.cooling || src.coolingState).trim()
      ? String(src.thermal?.cooling || src.coolingState).trim()
      : '—',
    psiCpuSome10: psiCpuRaw !== null ? clamp(psiCpuRaw, 0, 100) : null,
    psiMemSome10: psiMemRaw !== null ? clamp(psiMemRaw, 0, 100) : null,
    psiIoSome10: psiIoRaw !== null ? clamp(psiIoRaw, 0, 100) : null,
    vulkanPreferred: typeof preferredIcd === 'string' && preferredIcd.trim() ? preferredIcd.trim() : 'Unavailable',
    vulkanCount: vkCountRaw !== null && vkCountRaw >= 0 ? Math.round(vkCountRaw) : null,
  };
}

function buildProcessList(servicesPayload) {
  const list = [];
  const rawServices = Array.isArray(servicesPayload?.services)
    ? servicesPayload.services
    : Array.isArray(servicesPayload)
      ? servicesPayload
      : [];

  for (let i = 0; i < rawServices.length; i += 1) {
    const svc = rawServices[i];
    if (!svc?.name) continue;
    const name = String(svc.name).trim();
    if (!name) continue;
    const rawState = String(svc.status || svc.state || 'unknown').toLowerCase();
    const isRunning = rawState === 'running' || rawState === 'active';
    const pidVal = finiteNum(svc.pid, null);
    const cpuVal = finiteNum(svc.cpu, null);
    const memVal = finiteNum(svc.memMiB ?? svc.mem_mib, null);
    const threadsVal = finiteNum(svc.threads, null);
    list.push({
      pid: pidVal !== null && pidVal > 0 ? Math.trunc(pidVal) : null,
      name,
      category: name.includes('shell') ? 'shell' : name.includes('run') ? 'runtime' : 'daemon',
      state: isRunning ? 'running' : rawState,
      cpu: cpuVal !== null ? clamp(cpuVal, 0, 100) : null,
      memMiB: memVal !== null ? Math.max(0, memVal) : null,
      threads: threadsVal !== null && threadsVal >= 1 ? Math.round(threadsVal) : null,
      user: svc.critical ? 'root' : 'kira',
    });
  }

  return list;
}

/**
 * Create the KiraSystemMonitor application element.
 * Supports both `createSysMonApp(api)` and `createSysMonApp(containerEl, ctx)`.
 */
export function createSysMonApp(apiOrContainer = {}, ctx = {}) {
  injectStyles();

  const isContainer = typeof HTMLElement !== 'undefined' && apiOrContainer instanceof HTMLElement;
  const hostContainer = isContainer ? apiOrContainer : null;
  const api = isContainer ? ctx?.api || {} : apiOrContainer || {};

  const root = document.createElement('section');
  root.className = 'kira-sysmon';
  root.dataset.app = 'sysmon';
  root.setAttribute('aria-label', 'System Monitor');

  const uid = Math.random().toString(36).slice(2, 8);
  const cpuHistory = [];
  const memHistory = [];
  const gpuHistory = [];

  const state = {
    status: normalizeStatus(null),
    doctorOk: false,
    doctorText: 'Doctor Checking…',
    wxPolicy: 'Checking…',
    processes: [],
    filterCategory: 'all',
    selectedDaemon: '',
    searchQuery: '',
    sortKey: 'cpu',
    sortDir: 'desc',
    live: false,
    loading: false,
    frameMs: 16.6,
    lastUpdated: new Date(),
  };

  let pollTimer = null;
  let rafId = 0;
  let lastRafTs = 0;
  let destroyed = false;

  root.innerHTML = `
    <header class="ksm-header">
      <div class="ksm-brand">
        <div class="ksm-logo" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="2.5 11.5 6 11.5 8.5 5 11.5 15 14 10 17.5 10"/>
          </svg>
        </div>
        <div class="ksm-title-wrap">
          <h2 class="ksm-title">System Monitor</h2>
          <span class="ksm-version-pill">${RELEASE_LABEL}</span>
        </div>
      </div>
      <div class="ksm-controls">
        <span class="ksm-pill is-ok" data-role="doctor-pill">
          <span class="ksm-dot"></span>
          <span data-role="doctor-text">${escapeHtml(state.doctorText)}</span>
        </span>
        <span class="ksm-pill is-ok" data-role="live-pill">
          <span class="ksm-dot"></span>
          <span data-role="live-text">LIVE · 5s</span>
        </span>
        <button type="button" class="ksm-btn" data-role="refresh-btn" aria-label="Refresh telemetry">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
            <polyline points="21 3 21 9 15 9"/>
          </svg>
          <span>Refresh</span>
        </button>
      </div>
    </header>

    <div class="ksm-spark-grid">
      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">CPU</div>
            <div class="ksm-spark-val" data-role="cpu-val">—</div>
          </div>
          <span class="ksm-spark-badge" data-role="cpu-cores">—</span>
        </div>
        <div class="ksm-spark-svg-wrap" data-role="cpu-spark"></div>
        <div class="ksm-spark-foot">
          <span data-role="cpu-sub">Frame 16.6 ms · 60Hz</span>
          <span data-role="cpu-arch">—</span>
        </div>
      </article>

      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">Memory</div>
            <div class="ksm-spark-val" data-role="mem-val">—</div>
          </div>
          <span class="ksm-spark-badge" data-role="mem-pct">—</span>
        </div>
        <div class="ksm-spark-svg-wrap" data-role="mem-spark"></div>
        <div class="ksm-spark-foot">
          <span data-role="mem-total">Total —</span>
          <span>MGLRU Active</span>
        </div>
      </article>

      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">GPU / Vulkan</div>
            <div class="ksm-spark-val is-compact" data-role="gpu-icd" title="${escapeHtml(state.status.vulkanPreferred)}">${escapeHtml(state.status.vulkanPreferred)}</div>
          </div>
          <span class="ksm-spark-badge" data-role="gpu-badge">—</span>
        </div>
        <div class="ksm-spark-svg-wrap" data-role="gpu-spark"></div>
        <div class="ksm-spark-foot">
          <span data-role="gpu-load">GPU —</span>
          <span data-role="psi-summary">PSI —</span>
        </div>
      </article>

      <article class="ksm-spark-card">
        <div class="ksm-spark-top">
          <div class="ksm-spark-head-text">
            <div class="ksm-spark-label">Thermal / Battery</div>
            <div class="ksm-spark-val" data-role="therm-val">—</div>
          </div>
          <span class="ksm-spark-badge" data-role="therm-badge">—</span>
        </div>
        <div class="ksm-meter-stack">
          <div class="ksm-meter-row">
            <span class="ksm-meter-key">SoC</span>
            <div class="ksm-meter-bar"><div class="ksm-meter-fill is-thermal is-cool" data-role="therm-bar" style="width:0%"></div></div>
            <span class="ksm-meter-num" data-role="therm-num">—</span>
          </div>
          <div class="ksm-meter-row">
            <span class="ksm-meter-key">Batt</span>
            <div class="ksm-meter-bar"><div class="ksm-meter-fill is-battery" data-role="batt-bar" style="width:0%"></div></div>
            <span class="ksm-meter-num" data-role="batt-num">—</span>
          </div>
        </div>
        <div class="ksm-spark-foot">
          <span data-role="power-src">—</span>
          <span data-role="cooling-state">—</span>
        </div>
      </article>
    </div>

    <section class="ksm-daemons-panel" aria-label="Live Daemons">
      <div class="ksm-daemons-head">
        <span class="ksm-daemons-title">Live Daemons</span>
        <span class="ksm-daemons-hint" data-role="daemons-hint">Click a daemon to filter processes</span>
      </div>
      <div class="ksm-daemons-grid" data-role="daemons-grid"></div>
    </section>

    <div class="ksm-meta-bar">
      <div class="ksm-meta-items">
        <span class="ksm-meta-item">Kernel <strong data-role="meta-kernel">${escapeHtml(state.status.kernel)}</strong></span>
        <span class="ksm-meta-item">Security <strong data-role="meta-security">${escapeHtml(state.wxPolicy)}</strong></span>
        <span class="ksm-meta-item">PSI <strong data-role="meta-psi">—</strong></span>
      </div>
      <span data-role="last-updated">Updated ${formatTime(state.lastUpdated)}</span>
    </div>

    <section class="ksm-proc-panel" aria-label="Live Process Table">
      <div class="ksm-proc-toolbar">
        <div class="ksm-proc-left">
          <h3 class="ksm-proc-heading" data-role="proc-heading">Processes (0)</h3>
          <div class="ksm-filter-pills" role="tablist" aria-label="Filter processes">
            <button type="button" class="ksm-filter-btn is-active" data-filter="all">All</button>
            <button type="button" class="ksm-filter-btn" data-filter="daemon">Daemons</button>
            <button type="button" class="ksm-filter-btn" data-filter="runtime">Runtime</button>
            <button type="button" class="ksm-filter-btn" data-filter="shell">Shell</button>
          </div>
        </div>
        <input type="search" class="ksm-search" data-role="proc-search" placeholder="Filter by process or PID…" aria-label="Filter processes" />
      </div>
      <div class="ksm-table-scroll">
        <table class="ksm-table">
          <thead>
            <tr>
              <th data-sort="name">Process <span class="ksm-sort-arrow" data-sort-ind="name"></span></th>
              <th data-sort="pid" class="is-num">PID <span class="ksm-sort-arrow" data-sort-ind="pid"></span></th>
              <th data-sort="state">State <span class="ksm-sort-arrow" data-sort-ind="state"></span></th>
              <th data-sort="cpu" class="is-num">CPU % <span class="ksm-sort-arrow" data-sort-ind="cpu"></span></th>
              <th data-sort="memMiB" class="is-num">Memory <span class="ksm-sort-arrow" data-sort-ind="memMiB"></span></th>
              <th data-sort="threads" class="is-num">Threads <span class="ksm-sort-arrow" data-sort-ind="threads"></span></th>
            </tr>
          </thead>
          <tbody data-role="proc-tbody"></tbody>
        </table>
      </div>
    </section>
  `;

  const q = (role) => root.querySelector(`[data-role="${role}"]`);
  const refs = {
    doctorPill: q('doctor-pill'),
    doctorText: q('doctor-text'),
    livePill: q('live-pill'),
    liveText: q('live-text'),
    refreshBtn: q('refresh-btn'),
    cpuVal: q('cpu-val'),
    cpuCores: q('cpu-cores'),
    cpuSpark: q('cpu-spark'),
    cpuSub: q('cpu-sub'),
    cpuArch: q('cpu-arch'),
    memVal: q('mem-val'),
    memPct: q('mem-pct'),
    memSpark: q('mem-spark'),
    memTotal: q('mem-total'),
    gpuIcd: q('gpu-icd'),
    gpuBadge: q('gpu-badge'),
    gpuSpark: q('gpu-spark'),
    gpuLoad: q('gpu-load'),
    psiSummary: q('psi-summary'),
    thermVal: q('therm-val'),
    thermBadge: q('therm-badge'),
    thermBar: q('therm-bar'),
    thermNum: q('therm-num'),
    battBar: q('batt-bar'),
    battNum: q('batt-num'),
    powerSrc: q('power-src'),
    coolingState: q('cooling-state'),
    daemonsGrid: q('daemons-grid'),
    daemonsHint: q('daemons-hint'),
    metaKernel: q('meta-kernel'),
    metaSecurity: q('meta-security'),
    metaPsi: q('meta-psi'),
    lastUpdated: q('last-updated'),
    procHeading: q('proc-heading'),
    procSearch: q('proc-search'),
    procTbody: q('proc-tbody'),
  };

  function renderSparkCards() {
    const st = state.status;
    const ramTotal = finiteNum(st.ramTotalGiB, null);
    const ramUsed = finiteNum(st.ramUsedGiB, null);
    const memPct = ramTotal && ramTotal > 0 && ramUsed !== null ? clamp((ramUsed / ramTotal) * 100, 0, 100) : null;
    const psiCpu = finiteNum(st.psiCpuSome10, null);
    const psiMem = finiteNum(st.psiMemSome10, null);
    const psiIo = finiteNum(st.psiIoSome10, null);
    const hasPsi = psiCpu !== null || psiMem !== null || psiIo !== null;
    const psiComposite = hasPsi
      ? clamp(((psiCpu ?? 0) + (psiMem ?? 0) + (psiIo ?? 0)) / 3, 0, 100)
      : null;
    const frameMs = clamp(finiteNum(state.frameMs, 16.6), 1, 1000);
    const hz = Math.round(1000 / frameMs);

    if (refs.cpuVal) refs.cpuVal.textContent = st.cpuLoadPct !== null ? `${clamp(st.cpuLoadPct, 0, 100).toFixed(1)}%` : '—';
    if (refs.cpuCores) refs.cpuCores.textContent = st.cpuCores !== null ? `${st.cpuCores} Cores` : '—';
    if (refs.cpuSub) refs.cpuSub.textContent = `Frame ${frameMs.toFixed(1)} ms · ${hz}Hz`;
    if (refs.cpuArch) refs.cpuArch.textContent = st.arch || '—';
    if (refs.cpuSpark) {
      refs.cpuSpark.innerHTML = buildSparklineSvg(cpuHistory, {
        stroke: 'var(--sm-accent)',
        fillId: `ksm-cpu-${uid}`,
        maxVal: 100,
      });
    }

    if (refs.memVal) refs.memVal.textContent = ramUsed !== null ? `${ramUsed.toFixed(2)} GiB` : '—';
    if (refs.memPct) refs.memPct.textContent = memPct !== null ? `${memPct.toFixed(1)}%` : '—';
    if (refs.memTotal) refs.memTotal.textContent = ramTotal !== null ? `Total ${ramTotal.toFixed(2)} GiB` : 'Total —';
    if (refs.memSpark) {
      refs.memSpark.innerHTML = buildSparklineSvg(memHistory, {
        stroke: 'var(--sm-violet)',
        fillId: `ksm-mem-${uid}`,
        maxVal: 100,
      });
    }

    if (refs.gpuIcd) {
      refs.gpuIcd.textContent = st.vulkanPreferred || 'Unavailable';
      refs.gpuIcd.title = st.vulkanPreferred || 'Unavailable';
    }
    if (refs.gpuBadge) {
      refs.gpuBadge.textContent = st.vulkanCount !== null ? `${st.vulkanCount} ICD${st.vulkanCount === 1 ? '' : 's'}` : '—';
      refs.gpuBadge.className = `ksm-spark-badge ${st.vulkanCount !== null && st.vulkanCount > 0 ? 'is-ok' : ''}`.trim();
    }
    if (refs.gpuLoad) refs.gpuLoad.textContent = st.gpuLoadPct !== null ? `GPU ${st.gpuLoadPct.toFixed(1)}%` : 'GPU —';
    if (refs.psiSummary) refs.psiSummary.textContent = psiComposite !== null ? `PSI ${psiComposite.toFixed(2)}%` : 'PSI —';
    if (refs.gpuSpark) {
      refs.gpuSpark.innerHTML = buildSparklineSvg(gpuHistory, {
        stroke: 'var(--sm-emerald)',
        fillId: `ksm-gpu-${uid}`,
        maxVal: 100,
      });
    }

    const tempC = st.cpuTempC !== null ? Math.round(st.cpuTempC) : null;
    const battPct = st.batteryPct !== null ? Math.round(st.batteryPct) : null;
    const thermState = tempC === null ? 'N/A' : tempC < 58 ? 'COOL' : tempC < 78 ? 'WARM' : 'HOT';
    const thermTone = tempC === null ? '' : tempC < 58 ? 'is-ok' : tempC < 78 ? 'is-warn' : 'is-hot';
    const thermFillTone = tempC === null ? 'is-cool' : tempC < 58 ? 'is-cool' : tempC < 78 ? '' : 'is-hot';

    if (refs.thermVal) {
      refs.thermVal.textContent =
        tempC !== null && battPct !== null
          ? `${tempC}°C · ${battPct}%`
          : tempC !== null
            ? `${tempC}°C`
            : battPct !== null
              ? `${battPct}%`
              : '—';
    }
    if (refs.thermBadge) {
      refs.thermBadge.textContent = thermState;
      refs.thermBadge.className = `ksm-spark-badge ${thermTone}`.trim();
    }
    if (refs.thermBar) {
      refs.thermBar.style.width = tempC !== null ? `${clamp(tempC, 5, 100)}%` : '0%';
      refs.thermBar.className = `ksm-meter-fill is-thermal ${thermFillTone}`.trim();
    }
    if (refs.thermNum) refs.thermNum.textContent = tempC !== null ? `${tempC}°C` : '—';
    if (refs.battBar) refs.battBar.style.width = battPct !== null ? `${clamp(battPct, 0, 100)}%` : '0%';
    if (refs.battNum) refs.battNum.textContent = battPct !== null ? `${battPct}%` : '—';
    if (refs.powerSrc) refs.powerSrc.textContent = st.powerSource || '—';
    if (refs.coolingState) refs.coolingState.textContent = st.coolingState || '—';

    if (refs.metaKernel) refs.metaKernel.textContent = st.kernel || '—';
    if (refs.metaSecurity) refs.metaSecurity.textContent = state.wxPolicy;
    if (refs.metaPsi) {
      refs.metaPsi.textContent = hasPsi
        ? `CPU ${(psiCpu ?? 0).toFixed(2)} · Mem ${(psiMem ?? 0).toFixed(2)} · IO ${(psiIo ?? 0).toFixed(2)}`
        : '—';
    }
    if (refs.lastUpdated) refs.lastUpdated.textContent = `Updated ${formatTime(state.lastUpdated)}`;

    if (refs.doctorPill) refs.doctorPill.className = `ksm-pill ${state.doctorOk ? 'is-ok' : 'is-warn'}`;
    if (refs.doctorText) refs.doctorText.textContent = state.doctorText;
    if (refs.livePill) refs.livePill.className = `ksm-pill ${state.live ? 'is-ok' : 'is-warn'}`;
    if (refs.liveText) refs.liveText.textContent = state.live ? 'LIVE · 5s' : 'STANDBY · 5s';
  }

  function renderDaemonStrip() {
    const activeDaemon = state.selectedDaemon || state.searchQuery.trim().toLowerCase();
    const byName = new Map(state.processes.map((p) => [p.name, p]));
    if (refs.daemonsHint) {
      refs.daemonsHint.textContent = state.selectedDaemon
        ? `Filtering: ${state.selectedDaemon} (click to clear)`
        : 'Click a daemon to filter processes';
    }

    refs.daemonsGrid.innerHTML = CORE_DAEMONS.map((daemonName) => {
      const proc = byName.get(daemonName) || {
        pid: null,
        name: daemonName,
        state: state.live ? 'standby' : 'offline',
        cpu: null,
        memMiB: null,
      };
      const dotCls = proc.state === 'running'
        ? 'is-running'
        : proc.state === 'stopped' || proc.state === 'halted'
          ? 'is-stopped'
          : 'is-sleeping';
      const selected = activeDaemon === daemonName;
      const pidLabel = proc.pid !== null ? `#${escapeHtml(proc.pid)}` : '—';
      const cpuLabel = proc.cpu !== null ? `${finiteNum(proc.cpu, 0).toFixed(1)}%` : '—';
      const memLabel = proc.memMiB !== null ? `${finiteNum(proc.memMiB, 0).toFixed(0)}M` : '—';
      return `
        <button type="button" class="ksm-daemon-card${selected ? ' is-selected' : ''}" data-daemon-name="${escapeHtml(daemonName)}" aria-pressed="${selected ? 'true' : 'false'}">
          <div class="ksm-daemon-top">
            <span class="ksm-daemon-name">
              <span class="ksm-daemon-dot ${dotCls}" aria-hidden="true"></span>
              <span>${escapeHtml(daemonName)}</span>
            </span>
            <span class="ksm-daemon-pid">${pidLabel}</span>
          </div>
          <div class="ksm-daemon-meta">
            <span>${escapeHtml(proc.state)}</span>
            <span>${cpuLabel} · ${memLabel}</span>
          </div>
        </button>
      `;
    }).join('');
  }

  function renderProcessTable() {
    const query = state.searchQuery.trim().toLowerCase();
    const filtered = state.processes.filter((proc) => {
      if (state.filterCategory !== 'all' && proc.category !== state.filterCategory) return false;
      if (!query) return true;
      return (
        proc.name.toLowerCase().includes(query) ||
        String(proc.pid).includes(query) ||
        proc.state.toLowerCase().includes(query)
      );
    });

    const dir = state.sortDir === 'asc' ? 1 : -1;
    filtered.sort((a, b) => {
      const av = a[state.sortKey];
      const bv = b[state.sortKey];
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      if (typeof av === 'number' && typeof bv === 'number') return (finiteNum(av, 0) - finiteNum(bv, 0)) * dir;
      return String(av).localeCompare(String(bv)) * dir;
    });

    if (refs.procHeading) refs.procHeading.textContent = `Processes (${filtered.length})`;

    for (const ind of root.querySelectorAll('[data-sort-ind]')) {
      const key = ind.getAttribute('data-sort-ind');
      ind.textContent = key === state.sortKey ? (state.sortDir === 'asc' ? '▲' : '▼') : '';
    }

    if (!refs.procTbody) return;

    if (!filtered.length) {
      const msg = state.processes.length === 0 && !state.live
        ? 'Awaiting live process telemetry…'
        : 'No matching processes.';
      refs.procTbody.innerHTML = `<tr><td colspan="6" class="ksm-empty">${msg}</td></tr>`;
      return;
    }

    refs.procTbody.innerHTML = filtered
      .map((proc) => {
        const stateCls = proc.state === 'running'
          ? 'is-running'
          : proc.state === 'stopped' || proc.state === 'halted'
            ? 'is-stopped'
            : 'is-sleeping';
        const pidStr = proc.pid !== null ? escapeHtml(proc.pid) : '—';
        const cpuStr = proc.cpu !== null ? `${finiteNum(proc.cpu, 0).toFixed(1)}%` : '—';
        const memStr = proc.memMiB !== null ? `${finiteNum(proc.memMiB, 0).toFixed(1)} MiB` : '—';
        const threadsStr = proc.threads !== null ? escapeHtml(proc.threads) : '—';
        return `
          <tr>
            <td>
              <span class="ksm-proc-name">
                <span>${escapeHtml(proc.name)}</span>
                <span class="ksm-cat-tag">${escapeHtml(proc.category)}</span>
              </span>
            </td>
            <td class="is-num">${pidStr}</td>
            <td><span class="ksm-state-pill ${stateCls}">${escapeHtml(proc.state)}</span></td>
            <td class="is-num">${cpuStr}</td>
            <td class="is-num">${memStr}</td>
            <td class="is-num">${threadsStr}</td>
          </tr>
        `;
      })
      .join('');
  }

  async function refreshTelemetry() {
    if (destroyed || state.loading) return;
    state.loading = true;
    refs.refreshBtn.disabled = true;
    refs.refreshBtn.classList.add('is-spinning');

    try {
      const [statusRes, secRes, svcRes, docRes] = await Promise.allSettled([
        fetchEndpointJson(api, '/api/status'),
        fetchEndpointJson(api, '/api/security'),
        fetchEndpointJson(api, '/api/services'),
        fetchEndpointJson(api, '/api/doctor'),
      ]);

      if (destroyed) return;

      const anyLive =
        (statusRes.status === 'fulfilled' && Boolean(statusRes.value)) ||
        (svcRes.status === 'fulfilled' && Boolean(svcRes.value)) ||
        (secRes.status === 'fulfilled' && Boolean(secRes.value));
      state.live = anyLive;

      if (statusRes.status === 'fulfilled' && statusRes.value) {
        state.status = normalizeStatus(statusRes.value);
        if (state.status.cpuLoadPct !== null) {
          cpuHistory.push(state.status.cpuLoadPct);
          if (cpuHistory.length > HISTORY_LEN) cpuHistory.shift();
        }
        if (state.status.ramTotalGiB && state.status.ramTotalGiB > 0 && state.status.ramUsedGiB !== null) {
          const memPct = clamp((state.status.ramUsedGiB / state.status.ramTotalGiB) * 100, 0, 100);
          memHistory.push(Number(memPct.toFixed(1)));
          if (memHistory.length > HISTORY_LEN) memHistory.shift();
        }
        if (state.status.gpuLoadPct !== null) {
          gpuHistory.push(state.status.gpuLoadPct);
          if (gpuHistory.length > HISTORY_LEN) gpuHistory.shift();
        }
      }

      if (secRes.status === 'fulfilled' && secRes.value) {
        const wxClean = secRes.value.wxClean !== false && finiteNum(secRes.value.wxViolations, 0) === 0;
        state.wxPolicy = wxClean ? 'W^X CLEAN · Seccomp · Landlock' : 'W^X REVIEW REQUIRED';
      } else if (!anyLive) {
        state.wxPolicy = 'Unavailable';
      }

      if (docRes.status === 'fulfilled' && docRes.value) {
        const ok = docRes.value.ok !== false && String(docRes.value.status || 'PASS').toUpperCase() !== 'FAIL';
        state.doctorOk = ok;
        state.doctorText = ok ? 'Doctor PASS' : 'Doctor WARN';
      } else if (!anyLive) {
        state.doctorOk = false;
        state.doctorText = 'Doctor UNAVAILABLE';
      }

      if (svcRes.status === 'fulfilled' && svcRes.value) {
        state.processes = buildProcessList(svcRes.value);
      } else if (!anyLive) {
        state.processes = [];
      }

      state.lastUpdated = new Date();
      renderSparkCards();
      renderDaemonStrip();
      renderProcessTable();
    } finally {
      state.loading = false;
      if (!destroyed) {
        refs.refreshBtn.disabled = false;
        refs.refreshBtn.classList.remove('is-spinning');
      }
    }
  }

  // Event wiring
  refs.refreshBtn.addEventListener('click', () => {
    refreshTelemetry();
  });

  const setFilterCategory = (category) => {
    state.filterCategory = category || 'all';
    for (const b of root.querySelectorAll('.ksm-filter-btn')) {
      b.classList.toggle('is-active', b.getAttribute('data-filter') === state.filterCategory);
    }
  };

  refs.procSearch.addEventListener('input', (ev) => {
    state.searchQuery = ev.target.value || '';
    const norm = state.searchQuery.trim().toLowerCase();
    state.selectedDaemon = CORE_DAEMONS.includes(norm) ? norm : '';
    renderDaemonStrip();
    renderProcessTable();
  });

  refs.daemonsGrid.addEventListener('click', (ev) => {
    const card = ev.target.closest('[data-daemon-name]');
    if (!card) return;
    const target = (card.getAttribute('data-daemon-name') || '').toLowerCase();
    const next = state.selectedDaemon === target ? '' : target;
    state.selectedDaemon = next;
    state.searchQuery = next;
    refs.procSearch.value = next;
    setFilterCategory('all');
    renderDaemonStrip();
    renderProcessTable();
  });

  for (const btn of root.querySelectorAll('.ksm-filter-btn')) {
    btn.addEventListener('click', () => {
      const nextCat = btn.getAttribute('data-filter') || 'all';
      if (state.selectedDaemon && nextCat !== 'all') {
        state.selectedDaemon = '';
        state.searchQuery = '';
        refs.procSearch.value = '';
        renderDaemonStrip();
      }
      setFilterCategory(nextCat);
      renderProcessTable();
    });
  }

  for (const th of root.querySelectorAll('th[data-sort]')) {
    th.addEventListener('click', () => {
      const key = th.getAttribute('data-sort');
      if (!key) return;
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        state.sortKey = key;
        state.sortDir = key === 'name' || key === 'state' ? 'asc' : 'desc';
      }
      renderProcessTable();
    });
  }

  // Lightweight RAF frame-time sampler
  if (typeof requestAnimationFrame === 'function') {
    const sampleFrame = (ts) => {
      if (destroyed) return;
      if (lastRafTs > 0) {
        const delta = ts - lastRafTs;
        if (delta > 4 && delta < 100) {
          state.frameMs = state.frameMs * 0.85 + delta * 0.15;
        }
      }
      lastRafTs = ts;
      rafId = requestAnimationFrame(sampleFrame);
    };
    rafId = requestAnimationFrame(sampleFrame);
  }

  renderSparkCards();
  renderDaemonStrip();
  renderProcessTable();
  refreshTelemetry();
  pollTimer = setInterval(refreshTelemetry, POLL_INTERVAL_MS);

  root.destroy = () => {
    destroyed = true;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (rafId && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  if (hostContainer) {
    hostContainer.innerHTML = '';
    hostContainer.appendChild(root);
  }

  return root;
}

export const createSysmonApp = createSysMonApp;
export default createSysMonApp;
