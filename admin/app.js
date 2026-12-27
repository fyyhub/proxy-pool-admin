'use strict';

const TOKEN_KEY = 'proxy-pool-admin-token';
const STATUS_ORDER = ['active', 'suspect', 'new', 'cooling', 'banned'];
const LABELS = {
  status: { new: '待验证', active: '可用', suspect: '观察', cooling: '冷却', banned: '拉黑' },
  health: { ok: '正常', anomaly: '异常', failed: '失败', unknown: '未运行' },
  run: { ok: '正常', anomaly: '异常', failed: '失败', running: '运行中' },
  event: {
    source_anomaly: '来源异常',
    source_failed: '来源运行失败',
    network_down: '网络检查失败',
    mass_failure: '批量失败，暂缓写入',
  },
  flow: { collector: '采集', validator: '验证', gateway: '网关' },
  check: { ok: '通过', failed: '失败', tampered: '篡改' },
  stage: { tcp: 'TCP 连接', http: 'HTTP 判定', https: 'HTTPS 判定', target: '目标网站' },
  trigger: { schedule: '定时', manual: '手动', report: '爬虫回报' },
  route: {
    overview: '总览',
    sources: '来源管理',
    scripts: '采集脚本',
    files: '文件与导入',
    dryrun: '试运行',
    proxies: '代理节点',
  },
};
const SORTS = [
  ['recent', '最近检查'],
  ['latency', '延迟最低'],
  ['success', '成功率最高'],
  ['next_check', '下次检查最早'],
  ['first_seen', '最新发现'],
];
const PAGE_SIZE = 50;
const ROW_BATCH = 200;
const sourceChanges = typeof BroadcastChannel === 'function' ? new BroadcastChannel('pool-sources') : null;

const els = {
  shell: document.getElementById('shell'),
  view: document.getElementById('view'),
  nav: document.getElementById('nav'),
  sidebarFoot: document.getElementById('sidebar-foot'),
  tools: document.getElementById('tools'),
  crumb: document.getElementById('crumb'),
  updated: document.getElementById('updated'),
  toast: document.getElementById('toast'),
  dialog: document.getElementById('dialog'),
};

const state = {
  skew: 0,
  seq: 0,
  timers: new Set(),
  listQuery: '',
  expanded: new Set(),
  dryrun: null,
  animated: false,
};

class AuthError extends Error {}

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

/* ---------- DOM ---------- */

function h(tag, attrs, ...children) {
  return build(document.createElement(tag), attrs, children);
}

function s(tag, attrs, ...children) {
  return build(document.createElementNS('http://www.w3.org/2000/svg', tag), attrs, children);
}

function build(el, attrs, children) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value == null || value === false) continue;
    if (key === 'style') {
      for (const [prop, v] of Object.entries(value)) el.style.setProperty(prop, String(v));
    } else if (key.startsWith('on')) {
      el.addEventListener(key.slice(2), value);
    } else if (key === 'value' && (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT')) {
      // textarea 的显示内容来自 .value，setAttribute('value') 会留空。
      el.value = String(value);
      el.setAttribute('value', String(value));
    } else {
      el.setAttribute(key, value === true ? '' : String(value));
    }
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : String(child));
  }
  return el;
}

function fill(el, ...children) {
  el.replaceChildren(...children.flat(Infinity).filter((c) => c != null && c !== false));
  return el;
}

const ROLES = { TABLE: 'table', THEAD: 'rowgroup', TBODY: 'rowgroup', TR: 'row', TD: 'cell' };

function stackRoles(tableEl) {
  for (const node of [tableEl, ...tableEl.querySelectorAll('thead, tbody, tr, th, td')]) {
    const role = node.tagName === 'TH'
      ? (node.getAttribute('scope') === 'col' ? 'columnheader' : 'rowheader')
      : ROLES[node.tagName];
    if (role) node.setAttribute('role', role);
  }
  return tableEl;
}

function table(className, headers, rows) {
  return stackRoles(h('table', { class: `table ${className}` },
    h('thead', {}, h('tr', {}, headers.map((header) => {
      const [label, align] = Array.isArray(header) ? header : [header];
      return h('th', { scope: 'col', class: align || null }, label);
    }))),
    h('tbody', {}, rows),
  ));
}

function copyButton(text, label = '复制地址') {
  return h('button', {
    class: 'btn quiet sm',
    type: 'button',
    'aria-label': `${label} ${text}`,
    title: label,
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(text);
        notify(`已复制 ${text}`);
      } catch {
        notify('浏览器不允许自动复制，请手动选择复制', 'bad');
      }
    },
  },
    s('svg', { class: 'btn-icon', viewBox: '0 0 20 20', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
      s('rect', { x: '7', y: '7', width: '10', height: '10', rx: '2' }),
      s('path', { d: 'M13 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2' }),
    ),
    h('span', {}, '复制'),
  );
}

/* ---------- 格式 ---------- */

const fmt = (n) => (n == null ? '—' : Number(n).toLocaleString('zh-CN'));
const pct = (x) => (x == null || Number.isNaN(x) ? '—' : `${(x * 100).toFixed(1)}%`);
const nowS = () => Date.now() / 1000 + state.skew;

function relative(ts) {
  if (ts == null) return '—';
  const diff = Math.round(nowS() - ts);
  const abs = Math.abs(diff);
  if (abs < 10) return diff >= 0 ? '刚刚' : '马上';
  let text;
  if (abs < 60) text = `${abs} 秒`;
  else if (abs < 3600) text = `${Math.floor(abs / 60)} 分钟`;
  else if (abs < 86400) text = `${Math.floor(abs / 3600)} 小时`;
  else text = `${Math.floor(abs / 86400)} 天`;
  return diff >= 0 ? `${text}前` : `${text}后`;
}

function absolute(ts) {
  return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
}

function clock(ts, withSeconds = false) {
  return new Date(ts * 1000).toLocaleTimeString('zh-CN', {
    hour12: false, hour: '2-digit', minute: '2-digit', second: withSeconds ? '2-digit' : undefined,
  });
}

function timeEl(ts, text) {
  if (ts == null) return '—';
  return h('time', { datetime: new Date(ts * 1000).toISOString(), title: absolute(ts) }, text ?? relative(ts));
}

function duration(seconds) {
  if (seconds % 86400 === 0) return `${seconds / 86400} 天`;
  if (seconds % 3600 === 0) return `${seconds / 3600} 小时`;
  if (seconds % 60 === 0) return `${seconds / 60} 分钟`;
  return `${seconds} 秒`;
}

function millis(value) {
  if (value == null) return '—';
  return value >= 1000 ? `${(value / 1000).toFixed(1)} 秒` : `${value} ms`;
}

function latencyEl(value) {
  if (value == null) return '—';
  const tone = value <= 500 ? 'ok-text' : (value >= 2000 ? 'warn-text' : null);
  return h('span', { class: tone }, millis(value));
}

function address(p) {
  const host = p.host.includes(':') ? `[${p.host}]` : p.host;
  return `${p.protocol}://${host}:${p.port}`;
}

function httpsLabel(value) {
  if (value == null) return chip('未测', 'soft');
  return value ? chip('支持', 'ok') : chip('不支持', 'off');
}

function httpsText(value) {
  if (value == null) return '未测';
  return value ? '支持' : '不支持';
}

const chip = (text, tone = '') => h('span', { class: `chip ${tone}` }, text);
const statusChip = (status) => chip(LABELS.status[status] || status, `s-${status}`);

function healthChip(source) {
  if (!source.in_config) return chip('已从配置删除', 'off');
  if (!source.enabled) return chip('已停用', 'off');
  const tone = { ok: 'ok', anomaly: 'bad', failed: 'bad' }[source.health] || 'soft';
  return chip(LABELS.health[source.health] || source.health, tone);
}

function runChip(run) {
  const tone = { ok: 'ok', anomaly: 'bad', failed: 'bad' }[run.status] || 'soft';
  return chip(LABELS.run[run.status] || run.status, tone);
}

function exitText(run) {
  if (run.timed_out) return '超时';
  if (run.exit_code == null) return run.status === 'running' ? '—' : '无法启动';
  return String(run.exit_code);
}

function fact(label, value, tone) {
  return h('div', { class: tone === 'wide' ? 'wide' : null },
    h('dt', {}, label),
    h('dd', { class: tone && tone !== 'wide' ? tone : null }, value));
}

function pageHead(title, lead, ...extra) {
  const actions = extra.flat(Infinity).filter((c) => c != null && c !== false);
  return h('div', { class: 'page-head' },
    h('div', {}, h('h1', {}, title), lead ? h('p', { class: 'lead' }, lead) : null),
    actions.length ? h('div', { class: 'page-head-actions' }, actions) : null,
  );
}

function terminalBlock(title, content) {
  return h('div', { class: 'terminal' },
    h('div', { class: 'terminal-head' }, h('span', {}, title)),
    h('pre', { class: 'log', tabindex: 0 }, content),
  );
}

function commandSummary(run) {
  return run.slice(1).map((arg) => (/^https?:\/\//.test(arg) ? `…/${arg.split('/').pop()}` : arg)).join(' ');
}

/* ---------- 请求 ---------- */

async function api(path, { method = 'GET', body, raw = false } = {}) {
  const headers = { Authorization: `Bearer ${sessionStorage.getItem(TOKEN_KEY) || ''}` };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(`api/${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
    });
  } catch {
    throw new ApiError('连不上管理服务，确认它还在运行', 0);
  }
  if (raw && response.ok) return response;
  const data = await response.json().catch(() => null);
  if (response.status === 401) {
    sessionStorage.removeItem(TOKEN_KEY);
    throw new AuthError(data?.detail || '口令不对');
  }
  if (!response.ok) {
    const detail = typeof data?.detail === 'string' ? data.detail : `请求没有成功（${response.status}）`;
    throw new ApiError(detail, response.status);
  }
  if (data && typeof data.now === 'number') state.skew = data.now - Date.now() / 1000;
  return data;
}

let toastTimer;
function notify(text, tone = '') {
  els.toast.textContent = text;
  els.toast.className = `toast show ${tone}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { els.toast.className = 'toast'; }, 4000);
}

function failAction(error) {
  if (error instanceof AuthError) renderLogin('口令不对或已经失效，请重新输入');
  else notify(error.message, 'bad');
}

async function act(button, path, body) {
  button.disabled = true;
  try {
    const result = await api(path, { method: 'POST', body });
    notify(result?.message || '已完成');
    await route({ refresh: true });
  } catch (error) {
    failAction(error);
    button.disabled = false;
  }
}

/* ---------- 路由 ---------- */

const ROUTES = [
  [/^\/overview$/, 'overview', renderOverview],
  [/^\/sources$/, 'sources', renderSources],
  [/^\/scripts$/, 'scripts', renderScripts],
  [/^\/scripts\/new$/, 'scripts', renderNewScript],
  [/^\/scripts\/(builtin|custom)\/([^/]+)$/, 'scripts', renderScript],
  [/^\/files$/, 'files', renderFiles],
  [/^\/dryrun$/, 'dryrun', renderDryrun],
  [/^\/proxies\/(\d+)$/, 'proxies', renderProxyDetail],
  [/^\/proxies$/, 'proxies', renderProxies],
];

function clearView() {
  for (const id of state.timers) clearInterval(id);
  state.timers.clear();
  if (sourceChanges) sourceChanges.onmessage = null;
}

function every(ms, fn) {
  const id = setInterval(() => {
    const typing = els.view.contains(document.activeElement)
      && document.activeElement.matches('input, select, textarea');
    if (!document.hidden && !typing && !els.dialog.open) fn();
  }, ms);
  state.timers.add(id);
}

async function route({ refresh = false } = {}) {
  const [path, query = ''] = (location.hash.slice(1) || '/overview').split('?');
  clearView();
  const seq = ++state.seq;
  const ctx = { current: () => seq === state.seq, query: new URLSearchParams(query) };

  if (!sessionStorage.getItem(TOKEN_KEY)) return renderLogin();
  const match = ROUTES.map(([pattern, name, render]) => [path.match(pattern), name, render]).find(([m]) => m);
  if (!match) {
    location.replace('#/overview');
    return;
  }
  const [found, name, render] = match;
  if (sourceChanges && (path === '/sources' || path === '/scripts')) {
    sourceChanges.onmessage = ({ data }) => {
      if (path === '/sources' || data === 'config') route({ refresh: true });
    };
  }
  els.shell.classList.remove('is-login');
  els.nav.hidden = false;
  els.sidebarFoot.hidden = false;
  els.tools.hidden = false;
  els.crumb.textContent = LABELS.route[name] || name;
  for (const link of els.nav.querySelectorAll('a')) {
    if (link.dataset.route === name) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  if (!refresh) {
    els.view.replaceChildren(h('div', { class: 'loading-box' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), '正在加载…'));
  }
  els.view.setAttribute('aria-busy', 'true');
  try {
    await render(ctx, ...found.slice(1));
    if (!ctx.current()) return;
    els.updated.textContent = `更新于 ${clock(Date.now() / 1000, true)}`;
    if (!refresh) {
      window.scrollTo(0, 0);
      els.view.focus({ preventScroll: true });
    }
  } catch (error) {
    if (!ctx.current()) return;
    if (error instanceof AuthError) {
      renderLogin('口令不对或已经失效，请重新输入');
      return;
    }
    els.view.replaceChildren(h('div', { class: 'note bad', role: 'alert' },
      h('div', { class: 'note-body' }, h('p', {}, error.message)),
      h('button', { class: 'btn', type: 'button', onclick: () => route() }, '重试'),
    ));
  } finally {
    if (ctx.current()) els.view.removeAttribute('aria-busy');
  }
}

function renderLogin(message) {
  clearView();
  state.seq += 1;
  els.shell.classList.add('is-login');
  els.nav.hidden = true;
  els.sidebarFoot.hidden = true;
  els.tools.hidden = true;
  document.title = '登录 · 代理池管理';
  const input = h('input', {
    id: 'token',
    type: 'password',
    autocomplete: 'current-password',
    placeholder: '输入 ADMIN_TOKEN',
    required: true,
    spellcheck: 'false',
  });
  const error = h('p', { class: 'form-error', role: 'alert' }, message || '');
  const button = h('button', { class: 'btn primary login-submit', type: 'submit' }, '进入控制台');
  const form = h('form', {
    class: 'login-form',
    onsubmit: async (event) => {
      event.preventDefault();
      button.disabled = true;
      error.textContent = '';
      sessionStorage.setItem(TOKEN_KEY, input.value.trim());
      try {
        await api('session');
        await route();
      } catch (err) {
        error.textContent = err instanceof AuthError ? '口令不对' : err.message;
        button.disabled = false;
        input.select();
      }
    },
  },
    h('label', { class: 'field', for: 'token' }, h('span', {}, '管理口令'), input),
    error,
    button,
  );

  const card = h('div', { class: 'login-card' },
    h('div', { class: 'login-brand' },
      h('span', { class: 'brand-mark', 'aria-hidden': 'true' },
        s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
          s('path', { d: 'M2 12c2-2.2 4-2.2 6 0s4 2.2 6 0 4-2.2 6 0' }),
          s('path', { d: 'M2 17c2-2.2 4-2.2 6 0s4 2.2 6 0 4-2.2 6 0' }),
          s('path', { d: 'M4 7h16' }),
        )),
      h('div', { class: 'brand-text' },
        h('h1', {}, '代理池管理'),
        h('span', { class: 'brand-sub' }, 'Proxy Pool Console'),
      ),
    ),
    form,
    h('p', { class: 'login-hint' }, '请输入启动服务时设置的 ADMIN_TOKEN。口令仅保存在当前浏览器标签页的会话存储中，关闭后需重新验证。'),
  );
  els.view.replaceChildren(card);
  input.focus();
}

/* ---------- 总览 ---------- */

async function renderOverview(ctx) {
  const data = await api('overview');
  if (!ctx.current()) return;
  document.title = '总览 · 代理池管理';
  const { counts, settings } = data;
  const lowActive = counts.active < settings.min_active;
  const lowHttps = data.https_active < settings.min_https;
  const animate = !state.animated;
  state.animated = true;

  const onlineFlows = Object.values(data.flows).filter((f) => f.online).length;
  const totalFlows = Object.keys(LABELS.flow).length;

  els.view.replaceChildren(
    pageHead('总览', '实时监控可用代理水位、三条核心流程健康状态与待处理告警。', exportProxiesButton()),
    alertsSection(data, lowActive, lowHttps),
    h('section', { class: 'kpi-grid', 'aria-label': '核心指标' },
      kpiCard('可用代理', fmt(counts.active), `告警下限 ${fmt(settings.min_active)}`, lowActive ? chip('低于下限', 'bad') : chip('水位正常', 'ok'), lowActive),
      kpiCard('HTTPS 可用', fmt(data.https_active), `告警下限 ${fmt(settings.min_https)}`, lowHttps ? chip('低于下限', 'bad') : chip('水位正常', 'ok'), lowHttps),
      kpiCard('代理池总量', fmt(data.total), `待验证 ${fmt(counts.new)} · 观察 ${fmt(counts.suspect)}`, chip(`可用占比 ${data.total ? ((counts.active / data.total) * 100).toFixed(1) : '0.0'}%`, 'soft'), false),
      kpiCard('运行流程', `${onlineFlows} / ${totalFlows}`, `近 1 小时检查 ${fmt(data.checker.checks_1h)} 次`, onlineFlows === totalFlows ? chip('全部在线', 'ok') : chip('部分离线', 'bad'), onlineFlows < totalFlows),
    ),
    h('section', { class: 'tanks', 'aria-label': '24 小时水位走势' },
      tank({ id: 'active', title: '可用代理水位', value: counts.active, min: settings.min_active, trend: data.trend, key: 'active', low: lowActive, animate }),
      tank({ id: 'https', title: 'HTTPS 可用水位', value: data.https_active, min: settings.min_https, trend: data.trend, key: 'https', low: lowHttps, animate }),
    ),
    statusSection(data),
    h('div', { class: 'split' }, protocolSection(data), flowsSection(data)),
    settingsSection(settings),
  );
  every(30000, () => route({ refresh: true }));
}

function kpiCard(label, value, sub, badge, isBad) {
  return h('div', { class: `kpi${isBad ? ' is-bad' : ''}` },
    h('div', { class: 'kpi-top' },
      h('span', { class: 'kpi-label' }, label),
      badge,
    ),
    h('div', { class: 'kpi-val' }, value),
    h('div', { class: 'kpi-sub' }, sub),
  );
}

function alertsSection(data, lowActive, lowHttps) {
  const items = [];
  if (lowActive) {
    items.push(alertItem('可用代理不足', `现在 ${fmt(data.counts.active)} 个，低于下限 ${fmt(data.settings.min_active)}。`));
  }
  if (lowHttps) {
    items.push(alertItem('HTTPS 可用不足',
      `能访问 HTTPS 的只有 ${fmt(data.https_active)} 个，低于下限 ${fmt(data.settings.min_https)}。公开代理撑不住时，可接入付费代理或自建节点。`));
  }
  for (const event of data.alerts) {
    items.push(alertItem(LABELS.event[event.kind] || event.kind, event.message, event));
  }
  if (!items.length) {
    return h('div', { class: 'calm-banner', role: 'status' },
      h('span', { class: 'dot', 'aria-hidden': 'true' }),
      '系统运行平稳，当前没有需要处理的告警。',
    );
  }
  return h('section', { class: 'alerts', 'aria-labelledby': 'h-alerts' },
    h('h2', { id: 'h-alerts', class: 'sr-only' }, '告警'),
    h('ul', {}, items),
  );
}

function alertItem(label, message, event) {
  const ack = event ? h('button', {
    class: 'btn sm', type: 'button', onclick: () => act(ack, `alerts/${event.id}/ack`),
  }, '知道了') : null;
  return h('li', { class: 'alert' },
    chip(label, 'bad'),
    h('p', {}, event?.subject ? [h('b', {}, event.subject), '：'] : null, message),
    event ? timeEl(event.created_at) : null,
    event?.kind?.startsWith('source_') ? h('a', { class: 'btn quiet sm', href: '#/sources' }, '查看来源') : null,
    ack,
  );
}

function tank({ id, title, value, min, trend, key, low, animate }) {
  const W = 1000;
  const H = 300;
  const end = nowS();
  const start = end - 86400;
  const points = trend.filter((p) => p.t >= start);
  const values = points.map((p) => p[key]);
  const top = Math.max(min, value, ...values, 1) * 1.25;
  const x = (t) => ((t - start) / 86400) * W;
  const y = (v) => H - (v / top) * H;
  const gradId = `water-grad-${id}`;
  const color = low ? '#c6372c' : '#0c6e8c';

  const chart = h('div', { class: `tank-chart${low ? ' low' : ''}${animate ? ' rise' : ''}` });
  if (points.length) {
    const line = points.map((p) => `${x(p.t).toFixed(1)},${y(p[key]).toFixed(1)}`);
    const first = x(points[0].t).toFixed(1);
    const last = x(points.at(-1).t).toFixed(1);
    chart.append(s('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true', focusable: 'false' },
      s('defs', {},
        s('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' },
          s('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': '0.28' }),
          s('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': '0.03' }),
        ),
      ),
      s('path', { fill: `url(#${gradId})`, d: `M${first},${H} L${line.join(' L')} L${last},${H} Z` }),
      s('path', { class: 'surface', d: `M${line.join(' L')}` }),
    ));
  } else {
    chart.append(h('p', { class: 'empty' }, '还没有记录，每 10 分钟采样一次'));
  }
  chart.append(h('div', { class: 'threshold', style: { top: `${((y(min) / H) * 100).toFixed(2)}%` } },
    h('span', {}, `下限 ${fmt(min)}`)));
  const cursor = h('div', { class: 'cursor', hidden: true });
  const cursorDot = h('div', { class: 'cursor-dot', hidden: true });
  chart.append(cursor, cursorDot);

  const readout = h('span', { class: 'readout' });
  const showLatest = () => {
    readout.textContent = `当前 ${fmt(value)} 个`;
    cursor.hidden = true;
    cursorDot.hidden = true;
  };
  showLatest();
  if (points.length) {
    chart.addEventListener('pointermove', (event) => {
      const rect = chart.getBoundingClientRect();
      const t = start + ((event.clientX - rect.left) / rect.width) * 86400;
      const nearest = points.reduce((a, b) => (Math.abs(b.t - t) < Math.abs(a.t - t) ? b : a));
      const leftPct = `${(x(nearest.t) / W) * 100}%`;
      const topPct = `${(y(nearest[key]) / H) * 100}%`;
      cursor.hidden = false;
      cursorDot.hidden = false;
      cursor.style.setProperty('left', leftPct);
      cursorDot.style.setProperty('left', leftPct);
      cursorDot.style.setProperty('top', topPct);
      readout.textContent = `${clock(nearest.t)} · ${fmt(nearest[key])} 个`;
    });
    chart.addEventListener('pointerleave', showLatest);
  }
  const range = points.length ? `24 小时最低 ${fmt(Math.min(...values))} · 最高 ${fmt(Math.max(...values))}` : '等待数据采样';

  return h('figure', { class: 'tank' },
    h('figcaption', { class: 'tank-head' },
      h('div', { class: 'tank-meta' },
        h('span', { class: 'tank-title' }, title),
        h('span', { class: 'tank-range' }, range),
      ),
      h('div', { class: 'tank-value-wrap' },
        h('span', { class: `tank-value${low ? ' low' : ''}` }, fmt(value)),
      ),
    ),
    h('div', { role: 'img', 'aria-label': `${title}现在 ${value} 个，下限 ${min} 个。${range}` }, chart),
    h('div', { class: 'tank-axis', 'aria-hidden': 'true' },
      h('span', {}, '24 小时前'), h('span', {}, '12 小时前'), h('span', {}, '现在')),
    h('div', { class: 'tank-foot', 'aria-hidden': 'true' },
      readout,
      h('span', { class: 'muted' }, '移动指针查看历史采样点')),
  );
}

function statusSection(data) {
  const { counts, total } = data;
  return h('section', { class: 'card', 'aria-labelledby': 'h-status' },
    h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' },
        h('h2', { id: 'h-status' }, '全部代理状态分布'),
        h('p', { class: 'panel-sub' }, `共 ${fmt(total)} 个代理。失效后先进入冷却档位，不直接删除；点击任意状态可跳转筛选。`),
      ),
      h('a', { class: 'btn quiet sm', href: '#/proxies' }, '查看全部代理 →'),
    ),
    h('div', { class: 'statusbar', 'aria-hidden': 'true' },
      STATUS_ORDER.filter((st) => counts[st]).map((st) => h('span', {
        class: `seg-${st}`, style: { 'flex-grow': counts[st] }, title: `${LABELS.status[st]} ${fmt(counts[st])}`,
      })),
    ),
    h('div', { class: 'legend-grid' }, STATUS_ORDER.map((st) => h('a', {
      class: 'legend-item',
      href: `#/proxies?status=${st}`,
    },
      h('span', { class: 'legend-left' },
        h('i', { class: `legend-dot seg-${st}`, 'aria-hidden': 'true' }),
        LABELS.status[st],
      ),
      h('span', { class: 'legend-right' },
        h('b', {}, fmt(counts[st])),
        h('span', {}, total ? `${((counts[st] / total) * 100).toFixed(1)}%` : '0.0%'),
      ),
    ))),
  );
}

function protocolSection(data) {
  const rows = data.kinds.map((kind) => h('tr', {},
    h('th', { scope: 'row' },
      h('a', { href: `#/proxies?status=active&protocol=${kind.protocol}` }, h('code', { class: 'code-pill' }, kind.protocol))),
    h('td', { class: 'num', 'data-label': '可用' }, fmt(kind.active)),
    h('td', { class: 'num', 'data-label': '其中能访问 HTTPS' }, fmt(kind.https)),
    h('td', { class: 'num', 'data-label': 'HTTPS 占比' }, kind.active ? pct(kind.https / kind.active) : '—'),
  ));
  return h('section', { class: 'card', 'aria-labelledby': 'h-kinds' },
    h('div', { class: 'panel-head' },
      h('h2', { id: 'h-kinds' }, '可用代理按协议分布'),
    ),
    rows.length
      ? h('div', { class: 'table-wrap' }, table('', ['协议', ['可用', 'num'], ['支持 HTTPS', 'num'], ['HTTPS 占比', 'num']], rows))
      : h('p', { class: 'muted' }, '还没有可用代理。'),
  );
}

function flowsSection(data) {
  const checker = data.checker;
  const sources = data.sources;
  const lag = checker.active_lag_s;
  return h('section', { class: 'card', 'aria-labelledby': 'h-flows' },
    h('div', { class: 'panel-head' },
      h('h2', { id: 'h-flows' }, '核心流程与检查状态'),
    ),
    h('ul', { class: 'flows' }, Object.entries(LABELS.flow).map(([key, label]) => {
      const flow = data.flows[key];
      const gw = data.gateway;
      return h('li', { class: `flow-item ${flow.online ? 'on' : 'off'}` },
        h('div', { class: 'flow-row' },
          h('span', { class: 'flow-name' },
            h('span', { class: 'dot', 'aria-hidden': 'true' }),
            label,
            chip(flow.online ? '在线' : '未运行', flow.online ? 'ok' : 'bad'),
          ),
          h('span', { class: 'flow-beat' }, flow.beat_at ? ['上次心跳 ', timeEl(flow.beat_at)] : '从未上报'),
        ),
        key === 'gateway' && gw
          ? h('div', { class: 'flow-extra' }, gw.enabled
            ? `${gw.url}${gw.auth ? '（需认证）' : '（无需认证）'} · 已转发 ${fmt(gw.stats.ok)} · 失败 ${fmt(gw.stats.failed)}`
            : '网关已停用')
          : null,
      );
    })),
    h('dl', { class: 'facts three' },
      fact('最近 1 小时检查', `${fmt(checker.checks_1h)} 次`),
      fact('到期待查', `${fmt(checker.due)} 个`),
      fact('最长复查延迟', lag == null ? '无延迟' : `${fmt(lag)} 秒`, lag > 60 ? 'bad' : null),
      fact('来源健康', h('a', { href: '#/sources' },
        `共 ${sources.total} 个（正常 ${sources.ok} / 异常 ${sources.anomaly} / 失败 ${sources.failed} / 停用 ${sources.total - sources.enabled}）`), 'wide'),
    ),
  );
}

function settingsSection(settings) {
  const active = h('input', { id: 'min-active', type: 'number', min: 0, max: 1000000, step: 1, required: true, value: settings.min_active });
  const https = h('input', { id: 'min-https', type: 'number', min: 0, max: 1000000, step: 1, required: true, value: settings.min_https });
  const button = h('button', { class: 'btn primary', type: 'submit' }, '保存下限');
  return h('section', { class: 'card', 'aria-labelledby': 'h-settings' },
    h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' },
        h('h2', { id: 'h-settings' }, '告警下限设置'),
        h('p', { class: 'panel-sub' }, '可用数量低于对应下限时，总览顶部自动显示告警并高亮水位图。'),
      ),
    ),
    h('form', {
      class: 'inline-form',
      onsubmit: async (event) => {
        event.preventDefault();
        button.disabled = true;
        try {
          await api('settings', { method: 'PUT', body: { min_active: Number(active.value), min_https: Number(https.value) } });
          notify('已保存告警下限');
          await route({ refresh: true });
        } catch (error) {
          failAction(error);
          button.disabled = false;
        }
      },
    },
      h('label', { class: 'field', for: 'min-active' }, h('span', {}, '可用代理下限'), active),
      h('label', { class: 'field', for: 'min-https' }, h('span', {}, 'HTTPS 可用下限'), https),
      button,
    ),
  );
}

/* ---------- 来源 ---------- */

async function renderSources(ctx) {
  const data = await api('sources');
  if (!ctx.current()) return;
  document.title = '来源 · 代理池管理';
  const reload = h('button', {
    class: 'btn', type: 'button',
    onclick: async () => {
      reload.disabled = true;
      try {
        const result = await api('sources/reload', { method: 'POST' });
        sourceChanges?.postMessage('config');
        const parts = [];
        if (result.added.length) parts.push(`新增 ${result.added.join('、')}`);
        if (result.removed.length) parts.push(`移除 ${result.removed.join('、')}`);
        notify(parts.length ? `已重新加载：${parts.join('；')}` : '已重新加载，来源没有增减');
        await route({ refresh: true });
      } catch (error) {
        failAction(error);
        reload.disabled = false;
      }
    },
  }, '重新加载 sources.yaml');

  const collector = data.collector;
  const metrics = h('div', { class: 'summary-metrics', 'aria-live': 'polite' });
  function updateMetrics() {
    const active = data.sources.filter((s) => s.enabled && s.in_config);
    const okCount = active.filter((s) => s.health === 'ok').length;
    const issueCount = active.filter((s) => s.health === 'anomaly' || s.health === 'failed').length;
    fill(metrics,
      h('span', {}, '已启用 ', h('b', {}, fmt(active.length))),
      h('span', {}, '正常 ', h('b', { class: 'ok-text' }, fmt(okCount))),
      h('span', {}, '异常/失败 ', h('b', { class: issueCount ? 'bad-text' : null }, fmt(issueCount))),
      h('span', {}, '已停用 ', h('b', {}, fmt(data.sources.length - active.length))),
    );
  }
  updateMetrics();

  async function toggleSource(src, button) {
    const enabled = !src.enabled;
    const focused = document.activeElement === button;
    button.disabled = true;
    button.textContent = enabled ? '启用中…' : '停用中…';
    try {
      const result = await api(`sources/${encodeURIComponent(src.name)}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' });
      notify(result.message);
      sourceChanges?.postMessage('status');
      if (!ctx.current()) {
        // 请求期间如有其他刷新，重新获取已提交的状态，避免旧快照覆盖本次操作。
        if (location.hash === '#/sources') await route({ refresh: true });
        return;
      }
      src.enabled = result.enabled ?? enabled;
      const row = stackRoles(sourceRow(src, toggleSource));
      button.closest('tr').replaceWith(row);
      if (focused && document.activeElement === document.body) {
        row.querySelector('[data-source-toggle]').focus({ preventScroll: true });
      }
      updateMetrics();
    } catch (error) {
      button.disabled = false;
      button.textContent = enabled ? '启用' : '停用';
      failAction(error);
    }
  }

  els.view.replaceChildren(
    pageHead(
      '来源管理',
      '“输出有效”是本次脚本格式通过去重后的数量；“最近出现”是统计窗口内列出的代理数，两者统计口径不同。',
      h('a', { class: 'btn quiet', href: '#/files' }, '编辑配置'),
      reload,
    ),
    h('div', { class: 'summary-strip' },
      h('div', { class: `flow-name ${collector.online ? 'on' : 'off'}` },
        h('span', { class: 'dot', 'aria-hidden': 'true' }),
        h('span', {}, collector.online
          ? '采集流程在线（每 5 秒调度到期来源）'
          : '采集流程离线（“立即运行”将在启动后执行）'),
      ),
      metrics,
    ),
    h('div', { class: 'table-card' },
      h('div', { class: 'table-wrap' }, table('stack',
        ['来源', '状态', '最近一次', ['有效 / 被拒 / 新增', 'num'], ['最近出现中可用', 'num'], ['独有可用', 'num'], '频率',
          h('span', { class: 'sr-only' }, '操作')],
        data.sources.flatMap((src) => sourceRows(src, toggleSource)),
      )),
    ),
  );
  if (data.sources.some((src) => src.running_since)) every(5000, () => route({ refresh: true }));
}

/* ---------- 采集脚本 ---------- */

const SCRIPT_NAME = /^[a-z0-9][a-z0-9_-]{0,62}\.py$/;
const SCRIPT_LIMIT = 128 * 1024;

function scriptHref(script) {
  return `#/scripts/${script.kind}/${encodeURIComponent(script.name)}`;
}

async function renderScripts(ctx) {
  const { scripts } = await api('scripts');
  if (!ctx.current()) return;
  document.title = '脚本 · 代理池管理';
  const rows = scripts.map((script) => h('tr', {},
    h('th', { scope: 'row' },
      h('a', { class: 'addr', href: scriptHref(script) }, h('code', {}, script.name)),
      h('code', { class: 'sub-line' }, script.path)),
    h('td', { 'data-label': '类型' }, chip(script.kind === 'builtin' ? '内置' : '自定义', script.kind === 'builtin' ? 'soft' : 's-new')),
    h('td', { class: 'wide', 'data-label': '引用来源' },
      script.sources.length
        ? h('span', { class: 'chips' }, script.sources.map((src) => chip(src, 'soft')))
        : h('span', { class: 'muted' }, '未引用')),
    h('td', { class: 'nowrap', 'data-label': '更新时间' }, timeEl(script.updated_at, absolute(script.updated_at))),
    h('td', { class: 'actions' },
      h('a', { class: 'btn quiet sm', href: scriptHref(script) }, script.kind === 'builtin' ? '查看' : '编辑'),
    ),
  ));
  fill(els.view,
    pageHead('采集脚本', '管理采集代理的 Python 脚本，并查看每个脚本被哪些来源引用。',
      h('a', { class: 'btn primary', href: '#/scripts/new' }, '新建或上传脚本')),
    rows.length
      ? h('div', { class: 'table-card' },
        h('div', { class: 'table-wrap' }, table('stack', ['脚本', '类型', '引用来源', '更新时间', h('span', { class: 'sr-only' }, '操作')], rows)))
      : h('div', { class: 'card empty-state' }, h('p', {}, '还没有采集脚本。')),
  );
}

async function renderNewScript(ctx) {
  const copy = ctx.query.get('copy');
  const original = copy ? await api(`scripts/builtin/${encodeURIComponent(copy)}`) : null;
  if (!ctx.current()) return;
  document.title = '新建脚本 · 代理池管理';
  fill(els.view,
    h('a', { class: 'back', href: '#/scripts' }, '← 返回脚本列表'),
    pageHead('新建脚本', '选择文件后点击“创建脚本”，系统会将来源写入 sources.yaml。来源名取自文件名，重名时自动加序号。'),
    scriptForm(ctx, null, original),
  );
}

async function renderScript(ctx, kind, name) {
  const script = await api(`scripts/${kind}/${name}`);
  if (!ctx.current()) return;
  document.title = `${script.name} · 代理池管理`;
  const builtin = kind === 'builtin';
  fill(els.view,
    h('a', { class: 'back', href: '#/scripts' }, '← 返回脚本列表'),
    pageHead(script.name, builtin ? '内置只读脚本，复制为自定义脚本后即可自由编辑。' : '自定义采集脚本，可直接在线修改并保存。',
      builtin ? h('a', { class: 'btn primary', href: `#/scripts/new?copy=${encodeURIComponent(script.name)}` }, '复制为自定义脚本') : null),
    h('section', { class: 'card', 'aria-label': '来源配置说明' },
      h('dl', { class: 'facts compact' },
        fact('类型', chip(builtin ? '内置脚本' : '自定义脚本', builtin ? 'soft' : 's-new')),
        fact('路径', h('code', { class: 'code-pill' }, script.path)),
        fact('引用来源', script.sources.length
          ? h('span', { class: 'chips' }, script.sources.map((source) =>
            h('a', { class: 'btn sm', href: `#/dryrun?source=${encodeURIComponent(source)}` }, `试运行 ${source}`)))
          : '未引用', 'wide'),
      ),
      script.sources.length ? null : builtin
        ? h('p', { class: 'panel-sub' }, '可在来源配置中填写 ', h('code', { class: 'code-pill' }, `run: [python, ${script.path}]`))
        : h('p', { class: 'panel-sub' }, '该脚本尚未配置来源。保存时会自动写入 sources.yaml，默认不启用定时采集。'),
      h('div', { class: 'form-actions' }, h('a', { href: '#/sources' }, '管理来源'), h('a', { href: '#/files' }, '编辑来源配置')),
    ),
    builtin
      ? h('section', { class: 'card' },
        h('h2', {}, '脚本内容'),
        h('textarea', { class: 'script-code', rows: 20, wrap: 'off', readonly: true, spellcheck: 'false', value: script.text }))
      : scriptForm(ctx, script),
  );
}

function scriptForm(ctx, script, original) {
  let revision = script?.revision;
  const name = h('input', {
    id: 'script-name', type: 'text', placeholder: 'example.py', required: true,
    maxlength: 66, spellcheck: 'false', autocomplete: 'off', value: original?.name || '',
  });
  const editor = h('textarea', {
    id: 'script-code', class: 'script-code', rows: 20, wrap: 'off',
    spellcheck: 'false', autocapitalize: 'off', value: script?.text ?? original?.text ?? '',
  });
  const enable = h('input', { type: 'checkbox', id: 'script-enable' });
  const error = h('p', { class: 'form-error', role: 'alert' });
  const save = h('button', { class: 'btn primary', type: 'submit' },
    script ? (script.sources.length ? '保存脚本' : '保存脚本并添加来源') : '创建脚本');
  const upload = h('input', {
    id: 'script-upload', type: 'file', accept: '.py',
    onchange: async () => {
      const file = upload.files[0];
      if (!file) return;
      error.textContent = '';
      save.disabled = upload.disabled = true;
      try {
        if (!/\.py$/i.test(file.name) || file.size > SCRIPT_LIMIT) {
          error.textContent = '请选择至多 128 KiB 的 .py 文件';
          return;
        }
        const content = await file.arrayBuffer();
        editor.value = new TextDecoder('utf-8', { fatal: true }).decode(content);
        name.value = file.name.toLowerCase();
        if (!SCRIPT_NAME.test(name.value)) name.focus();
      } catch {
        error.textContent = '无法读取脚本，请确认文件使用 UTF-8 编码';
      } finally {
        upload.value = '';
        save.disabled = upload.disabled = false;
      }
    },
  });
  const remove = script ? h('button', {
    class: 'btn danger', type: 'button',
    onclick: async () => {
      const affected = script.sources.length ? `\n将同时从 sources.yaml 移除以下来源\n${script.sources.join('、')}` : '';
      if (!window.confirm(`删除脚本 ${script.name}？${affected}`)) return;
      error.textContent = '';
      save.disabled = remove.disabled = true;
      try {
        const query = new URLSearchParams({ revision, sources: script.sources.join(',') });
        const result = await api(`scripts/custom/${encodeURIComponent(script.name)}?${query}`, { method: 'DELETE' });
        sourceChanges?.postMessage('config');
        if (!ctx.current()) return;
        if (result.removed?.includes(state.dryrun?.source)) state.dryrun = null;
        notify(result.message);
        location.hash = '#/scripts';
      } catch (err) {
        if (!ctx.current()) return;
        if (err instanceof AuthError) failAction(err);
        else error.textContent = err.message;
        save.disabled = remove.disabled = false;
      }
    },
  }, '删除脚本') : null;

  return h('form', {
    class: 'card',
    onsubmit: async (event) => {
      event.preventDefault();
      error.textContent = '';
      const filename = name.value.trim();
      if (!script && !SCRIPT_NAME.test(filename)) {
        error.textContent = '文件名须以小写字母或数字开头，可用小写字母、数字、下划线和连字符，并以 .py 结尾';
        name.focus();
        return;
      }
      if (new TextEncoder().encode(editor.value).length > SCRIPT_LIMIT) {
        error.textContent = '脚本最大为 128 KiB';
        return;
      }
      save.disabled = upload.disabled = true;
      if (remove) remove.disabled = true;
      try {
        const result = script
          ? await api(`scripts/custom/${encodeURIComponent(script.name)}`, { method: 'PUT', body: { text: editor.value, revision } })
          : await api('scripts', { method: 'POST', body: { name: filename, text: editor.value, enabled: enable.checked } });
        if (!script || result.added) sourceChanges?.postMessage('config');
        if (!ctx.current()) return;
        notify(result.message);
        if (script) {
          revision = result.revision;
          if (script.sources.includes(state.dryrun?.source)) state.dryrun = null;
          if (result.added) await route({ refresh: true });
        } else {
          location.hash = scriptHref({ kind: 'custom', name: result.name });
        }
      } catch (err) {
        if (!ctx.current()) return;
        if (err instanceof AuthError) failAction(err);
        else if (!script && err.status === 409 && err.message === '已有同名自定义脚本') {
          fill(error, '已有同名自定义脚本。', h('a', { href: scriptHref({ kind: 'custom', name: filename }) }, '前往编辑已有脚本'));
        } else error.textContent = err.message;
      } finally {
        save.disabled = upload.disabled = false;
        if (remove) remove.disabled = false;
      }
    },
  },
    script ? null : h('div', { class: 'inline-form script-fields' },
      h('label', { class: 'field', for: 'script-name' }, h('span', {}, '脚本文件名'), name),
      h('label', { class: 'field', for: 'script-upload' }, h('span', {}, '上传 UTF-8 编码的 .py 文件（可选）'), upload)),
    h('label', { class: 'field', for: 'script-code' }, h('span', {}, '脚本内容（每行输出一条 JSON 代理记录）'), editor),
    script ? null : h('div', { class: 'form-actions' },
      h('label', { class: 'script-enable' }, enable, '创建后启用定时采集'),
      h('span', { class: 'panel-sub' }, '未勾选也会添加来源。启用后每 30 分钟采集一次，超时 60 秒。')),
    error,
    h('div', { class: 'form-actions' }, save, remove),
  );
}

/* ---------- 文件与导入 ---------- */

async function renderFiles(ctx) {
  let file = await api('sources/file');
  if (!ctx.current()) return;
  document.title = '文件与导入 · 代理池管理';
  const yaml = h('textarea', { id: 'sources-file', class: 'code-editor', rows: 20, wrap: 'off', spellcheck: 'false', value: file.text });
  const filePath = h('code', { class: 'code-pill' }, file.path);
  const configNotice = h('p', { class: 'form-error', role: 'alert' });
  let savedText = yaml.value; // textarea 会将 CRLF 转为 LF。
  let readSeq = 0;
  const save = h('button', { class: 'btn primary', type: 'button' }, '校验并保存来源配置');
  const importText = h('textarea', { id: 'proxy-import', class: 'code-editor', rows: 14, spellcheck: 'false', placeholder: '每行一个 host:port、http://host:port，或 JSON 对象' });
  const protocol = h('select', { id: 'import-protocol' }, ['http', 'https', 'socks4', 'socks5'].map((p) => h('option', { value: p }, p)));
  const importButton = h('button', { class: 'btn primary', type: 'button' }, '导入并等待验证');

  async function refreshConfig() {
    const seq = ++readSeq;
    const latest = await api('sources/file');
    if (!ctx.current() || seq !== readSeq) return;
    if (yaml.value !== savedText) {
      if (latest.revision !== file.revision) {
        configNotice.textContent = '来源配置已更新。已保留本页未保存的修改，请先复制修改内容再刷新页面。';
      }
      return;
    }
    file = latest;
    filePath.textContent = file.path;
    yaml.value = file.text;
    savedText = yaml.value;
    configNotice.textContent = '';
  }
  if (sourceChanges) {
    sourceChanges.onmessage = ({ data }) => {
      if (data === 'config') refreshConfig().catch(failAction);
    };
  }

  save.addEventListener('click', async () => {
    save.disabled = yaml.readOnly = true;
    const text = yaml.value;
    try {
      const result = await api('sources/file', { method: 'PUT', body: { text, revision: file.revision } });
      sourceChanges?.postMessage('config');
      notify(result.message);
      savedText = text;
      await refreshConfig();
    } catch (error) { failAction(error); } finally { save.disabled = yaml.readOnly = false; }
  });

  importButton.addEventListener('click', async () => {
    if (!importText.value.trim()) return notify('先粘贴代理清单', 'bad');
    importButton.disabled = true;
    try {
      const result = await api('proxies/import', { method: 'POST', body: { text: importText.value, protocol: protocol.value } });
      notify(result.message);
      importText.value = '';
    } catch (error) { failAction(error); } finally { importButton.disabled = false; }
  });

  els.view.replaceChildren(
    pageHead('文件与导入', '在线编辑 sources.yaml 来源配置，或批量导入静态代理清单。',
      h('a', { class: 'btn', href: '#/scripts' }, '管理采集脚本')),
    h('div', { class: 'files-grid' },
      h('section', { class: 'card' },
        h('div', { class: 'panel-head' },
          h('div', { class: 'panel-head-left' },
            h('h2', {}, 'sources.yaml'),
            h('p', { class: 'panel-sub' }, '保存前会自动校验 YAML 格式与脚本引用，校验通过后立即生效。'),
          ),
          filePath,
        ),
        configNotice,
        yaml,
        h('div', { class: 'card-foot' },
          h('span', { class: 'panel-sub' }, '修改后可在试运行页验证新来源输出'),
          save,
        ),
      ),
      h('section', { class: 'card' },
        h('div', { class: 'panel-head' },
          h('div', { class: 'panel-head-left' },
            h('h2', {}, '批量导入代理清单'),
            h('p', { class: 'panel-sub' }, '支持每行 host:port、protocol://host:port 或 JSON。导入后进入待验证队列。'),
          ),
        ),
        importText,
        h('div', { class: 'card-foot' },
          h('label', { class: 'field', for: 'import-protocol' }, h('span', {}, '无前缀时的默认协议'), protocol),
          importButton,
        ),
      ),
    ),
  );
}

/* ---------- 来源记录 ---------- */

function sourceRow(src, toggleSource) {
  const run = src.last_run;
  const open = state.expanded.has(src.name);
  const detailId = `runs-${src.name}`;
  const name = encodeURIComponent(src.name);

  const runButton = h('button', {
    class: 'btn sm', type: 'button', disabled: !src.enabled || Boolean(src.running_since),
    'aria-label': `立即运行 ${src.name}`,
    onclick: () => act(runButton, `sources/${name}/run`),
  }, '运行');
  const toggleButton = h('button', {
    class: 'btn quiet sm', type: 'button', 'data-source-toggle': true,
    'aria-label': `${src.enabled ? '停用' : '启用'} ${src.name}`,
    onclick: () => toggleSource(src, toggleButton),
  }, src.enabled ? '停用' : '启用');
  const historyButton = h('button', {
    class: `btn sm ${open ? 'primary' : 'quiet'}`, type: 'button', 'aria-expanded': String(open), 'aria-controls': detailId,
    'aria-label': `${src.name} 的运行历史`,
    onclick: () => {
      if (open) state.expanded.delete(src.name);
      else state.expanded.add(src.name);
      route({ refresh: true });
    },
  }, open ? '收起' : '历史');

  let next = null;
  if (src.enabled && src.in_config) {
    next = h('span', { class: 'sub-line' },
      src.next_run_at <= nowS() ? '等待执行' : ['下次 ', timeEl(src.next_run_at)]);
  }

  return h('tr', { class: src.enabled ? null : 'is-off' },
    h('th', { scope: 'row' },
      h('span', { class: 'source-name' }, src.name),
      h('span', { class: 'command' }, commandSummary(src.run))),
    h('td', { 'data-label': '状态' },
      h('span', { class: 'chips' }, healthChip(src), src.running_since ? chip('运行中', 's-new') : null)),
    h('td', { class: 'nowrap', 'data-label': '最近一次' }, run
      ? [timeEl(run.finished_at || run.started_at),
        h('span', { class: 'sub-line' }, run.finished_at ? `耗时 ${run.finished_at - run.started_at} 秒` : '')]
      : h('span', { class: 'muted' }, '未运行')),
    h('td', { class: 'num', 'data-label': '有效 / 被拒 / 新增' },
      run ? [h('span', { class: run.status === 'anomaly' ? 'bad-text' : null }, fmt(run.accepted)),
        ` / ${fmt(run.rejected)} / ${fmt(run.new_proxies)}`] : '—',
      src.baseline != null ? h('span', { class: 'sub-line' }, `基准约 ${fmt(src.baseline)}`) : null),
    h('td', { class: 'num', 'data-label': '最近出现中可用' }, src.listed
      ? [h('b', {}, pct(src.listed_active / src.listed)), h('span', { class: 'sub-line' }, `${fmt(src.listed_active)} / ${fmt(src.listed)}`)]
      : '—'),
    h('td', { class: 'num', 'data-label': '独有可用' }, fmt(src.unique_active)),
    h('td', { class: 'nowrap', 'data-label': '频率' }, `每 ${duration(src.every_s)}`, next),
    h('td', { class: 'actions' },
      h('div', { class: 'btn-group' },
        src.in_config ? [
          runButton,
          toggleButton,
          h('a', { class: 'btn quiet sm', href: `#/dryrun?source=${name}`, 'aria-label': `试运行 ${src.name}` }, '试运行'),
        ] : null,
        historyButton,
      ),
    ),
  );
}

function sourceRows(src, toggleSource) {
  const main = sourceRow(src, toggleSource);
  if (!state.expanded.has(src.name)) return [main];
  const box = h('div', { class: 'source-detail' }, h('p', { class: 'muted' }, '正在加载运行记录…'));
  loadSourceDetail(src, box);
  return [main, h('tr', { class: 'detail', id: `runs-${src.name}` }, h('td', { colspan: 8 }, box))];
}

async function loadSourceDetail(src, box) {
  let data;
  try {
    data = await api(`sources/${encodeURIComponent(src.name)}/runs?limit=20`);
  } catch (error) {
    if (error instanceof AuthError) renderLogin('口令不对或已经失效，请重新输入');
    else box.replaceChildren(h('p', { class: 'form-error' }, error.message));
    return;
  }
  if (!box.isConnected) return;

  const parts = [];
  if (src.health === 'anomaly' && src.enabled) {
    const accept = h('button', {
      class: 'btn sm', type: 'button',
      onclick: () => act(accept, `sources/${encodeURIComponent(src.name)}/accept-baseline`),
    }, '确认当前数量为新基准');
    parts.push(h('div', { class: 'note bad' },
      h('div', { class: 'note-body' },
        h('p', {}, '最近一次的输出比平时少一半以上，多半是目标网站改版，建议先试运行排查脚本。如果来源规模确实缩小，可确认当前数量作为新基准。')),
      accept));
  } else if (src.health === 'failed' && src.enabled) {
    parts.push(h('div', { class: 'note bad' },
      h('div', { class: 'note-body' },
        h('p', {}, '最近一次运行失败。点击下方对应记录的“日志”查看报错信息，已输出的行仍会照常入库。'))));
  }
  parts.push(h('dl', { class: 'facts compact' },
    fact('执行命令', h('code', {}, src.run.join(' ')), 'wide'),
    fact('超时限制', `${src.timeout_s} 秒`),
    fact('环境变量', src.env.length ? src.env.join('、') : '无'),
  ));

  const logBox = h('div', { class: 'panel' });
  const rows = data.runs.map((run) => {
    const logButton = h('button', {
      class: 'btn quiet sm', type: 'button',
      onclick: async () => {
        logButton.disabled = true;
        try {
          const detail = await api(`runs/${run.id}`);
          logBox.replaceChildren(
            terminalBlock(`${src.name} · ${absolute(run.started_at)} 运行日志`, detail.log || '这次运行没有写任何日志。'),
          );
          logBox.scrollIntoView({ block: 'nearest' });
        } catch (error) {
          failAction(error);
        } finally {
          logButton.disabled = false;
        }
      },
    }, '日志');
    const reasons = run.reject_reasons.length === 1
      ? run.reject_reasons[0].label
      : run.reject_reasons.map((r) => `${r.label} ${fmt(r.count)}`).join('，');
    return h('tr', {},
      h('td', { class: 'nowrap', 'data-label': '开始' }, timeEl(run.started_at, absolute(run.started_at))),
      h('td', { 'data-label': '结果' }, runChip(run)),
      h('td', { class: 'num', 'data-label': '退出码' }, exitText(run)),
      h('td', { class: 'num', 'data-label': '输出' }, fmt(run.output_lines)),
      h('td', { class: 'num', 'data-label': '有效' }, fmt(run.accepted)),
      h('td', { 'data-label': '被拒' }, h('span', { class: 'num' }, fmt(run.rejected)),
        reasons ? h('span', { class: 'sub-line' }, reasons) : null),
      h('td', { class: 'num', 'data-label': '新增' }, fmt(run.new_proxies)),
      h('td', { class: 'num', 'data-label': '耗时' }, run.finished_at ? `${run.finished_at - run.started_at} 秒` : '—'),
      h('td', { class: 'actions' }, logButton),
    );
  });
  parts.push(rows.length
    ? h('div', { class: 'table-card' }, h('div', { class: 'table-wrap' }, table('stack',
      ['开始时间', '结果', ['退出码', 'num'], ['输出', 'num'], ['有效', 'num'], '被拒', ['新增', 'num'], ['耗时', 'num'],
        h('span', { class: 'sr-only' }, '日志')], rows)))
    : h('p', { class: 'muted' }, '还没有运行记录。'));
  parts.push(logBox);
  box.replaceChildren(...parts);
}

/* ---------- 试运行 ---------- */

async function renderDryrun(ctx) {
  const data = await api('sources');
  if (!ctx.current()) return;
  document.title = '试运行 · 代理池管理';
  const sources = data.sources.filter((src) => src.in_config);
  const wanted = ctx.query.get('source') || state.dryrun?.source || sources[0]?.name;

  const select = h('select', {
    id: 'dry-source', required: true,
    onchange: () => {
      history.replaceState(null, '', `#/dryrun?source=${encodeURIComponent(select.value)}`);
      if (state.dryrun?.source === select.value) showDryResult(result, state.dryrun, sources);
      else result.replaceChildren();
    },
  }, sources.map((src) => h('option', { value: src.name, selected: src.name === wanted },
    src.enabled ? src.name : `${src.name}（已停用）`)));
  const button = h('button', { class: 'btn primary', type: 'submit', disabled: !sources.length }, '开始试运行');
  const progress = h('p', { class: 'panel-sub', role: 'status' });
  const result = h('div', { class: 'dry-result' });

  const form = h('form', {
    class: 'card',
    onsubmit: async (event) => {
      event.preventDefault();
      const source = sources.find((src) => src.name === select.value);
      if (!source) return;
      button.disabled = true;
      select.disabled = true;
      result.replaceChildren();
      const started = Date.now();
      const tick = () => {
        progress.textContent = `正在执行 ${source.name}，已用 ${Math.round((Date.now() - started) / 1000)} 秒，超时上限 ${source.timeout_s} 秒…`;
      };
      tick();
      const timer = setInterval(tick, 1000);
      try {
        const report = await api('dryrun', { method: 'POST', body: { source: source.name } });
        state.dryrun = report;
        if (!ctx.current()) return;
        progress.textContent = '';
        showDryResult(result, report, sources);
        result.querySelector('h2')?.focus();
      } catch (error) {
        if (error instanceof AuthError) {
          renderLogin('口令不对或已经失效，请重新输入');
          return;
        }
        progress.textContent = '';
        result.replaceChildren(h('div', { class: 'note bad', role: 'alert' }, h('div', { class: 'note-body' }, h('p', {}, error.message))));
      } finally {
        clearInterval(timer);
        button.disabled = false;
        select.disabled = false;
      }
    },
  },
    h('div', { class: 'inline-form' },
      h('label', { class: 'field', for: 'dry-source' }, h('span', {}, '选择已登记的来源'), select),
      button,
    ),
    progress,
  );

  els.view.replaceChildren(
    pageHead('试运行', '检查脚本输出，试运行结果不会入库。确认结果后可在「来源」启用定时采集。'),
    form,
    result,
  );
  if (state.dryrun && state.dryrun.source === select.value) showDryResult(result, state.dryrun, sources);
}

function showDryResult(box, report, sources) {
  const source = sources.find((src) => src.name === report.source);
  const sum = report.summary;
  const flaggedNotes = report.rows.filter((row) => row.notes?.length).length;
  const filter = { status: 'all', code: null };
  let limit = ROW_BATCH;

  let exit;
  if (report.timed_out) exit = chip('超时', 'bad');
  else if (report.exit_code == null) exit = chip('无法启动', 'bad');
  else exit = chip(`退出码 ${report.exit_code}`, report.exit_code === 0 ? 'ok' : 'bad');

  const warnings = [];
  if (report.timed_out) warnings.push('超时被终止。正式运行时这次记为失败，已经输出的行照常入库。');
  else if (report.exit_code == null) warnings.push('脚本没能启动，请检查下方标准错误日志。');
  else if (report.exit_code !== 0) warnings.push('退出码不是 0。正式运行时这次记为失败，已经输出的行照常入库。');
  if (sum.lines === 0 && report.exit_code === 0) warnings.push('输出 0 行。正式运行时会按异常处理，多半是目标网站改版。');
  if (report.truncated) warnings.push('输出超过 20 万行，后面的行没有处理。');

  const enable = source && !source.enabled
    ? h('button', {
      class: 'btn primary sm', type: 'button',
      onclick: async () => {
        enable.disabled = true;
        try {
          const result = await api(`sources/${encodeURIComponent(source.name)}/enable`, { method: 'POST' });
          sourceChanges?.postMessage('status');
          source.enabled = true;
          notify(result.message);
          enable.replaceWith(chip('已启用', 'ok'));
        } catch (error) {
          failAction(error);
          enable.disabled = false;
        }
      },
    }, `启用 ${source.name}`)
    : null;

  const segments = [
    ['all', '全部', sum.lines],
    ['rejected', '被拒', sum.rejected],
    ['noted', '有提醒', flaggedNotes],
    ['accepted', '通过', sum.accepted],
    ['duplicate', '重复', sum.duplicates],
  ];
  const segmentBar = h('div', { class: 'segmented', role: 'group', 'aria-label': '按结果筛选' });
  const reasonBar = h('div', { class: 'chips' });
  const rowsBox = h('div', { class: 'panel' });

  const matches = (row) => {
    if (filter.code) return row.reason === filter.code || row.notes?.some((n) => n.code === filter.code);
    if (filter.status === 'all') return true;
    if (filter.status === 'noted') return Boolean(row.notes?.length);
    return row.status === filter.status;
  };

  const drawSegments = () => {
    segmentBar.replaceChildren(...segments.map(([key, label, count]) => h('button', {
      type: 'button', 'aria-pressed': String(!filter.code && filter.status === key),
      onclick: () => { filter.status = key; filter.code = null; limit = ROW_BATCH; draw(); },
    }, label, ' ', h('b', {}, fmt(count)))));
    reasonBar.replaceChildren(...[...report.reasons, ...report.notes].map((item) => h('button', {
      type: 'button', class: `chip ${report.reasons.includes(item) ? 'bad' : 'soft'}`,
      'aria-pressed': String(filter.code === item.code),
      onclick: () => { filter.code = filter.code === item.code ? null : item.code; limit = ROW_BATCH; draw(); },
    }, `${item.label} ${fmt(item.count)}`)));
  };

  const draw = () => {
    drawSegments();
    const visible = report.rows.filter(matches);
    const shown = visible.slice(0, limit);
    const more = visible.length > limit
      ? h('div', {}, h('button', { class: 'btn', type: 'button', onclick: () => { limit += ROW_BATCH; draw(); } },
        `再显示 ${Math.min(ROW_BATCH, visible.length - limit)} 行`))
      : null;
    fill(rowsBox,
      shown.length
        ? h('div', { class: 'table-card' }, h('div', { class: 'table-wrap' }, table('stack', [['行', 'num'], '脚本输出', '解析结果'], shown.map(dryRow))))
        : h('p', { class: 'muted' }, '没有符合条件的行。'),
      more,
    );
  };

  fill(box,
    h('section', { class: 'card' },
      h('div', { class: 'panel-head' },
        h('h2', { tabindex: -1 }, `试运行结果：${report.source}`),
        h('div', { class: 'dry-meta' },
          exit,
          h('span', { class: 'muted' }, `用时 ${millis(report.duration_ms)}`),
          h('span', { class: 'muted' }, `输出 ${fmt(sum.lines)} 行`),
        ),
      ),
      h('code', { class: 'code-pill' }, report.command.join(' ')),
      warnings.length || enable
        ? h('div', { class: `note${warnings.length ? ' bad' : ''}` },
          h('div', { class: 'note-body' },
            warnings.map((w) => h('p', {}, w)),
            enable ? h('p', {}, '确认输出没问题后可以直接启用，之后按 sources.yaml 里的频率自动运行。') : null,
          ),
          enable)
        : null,
      h('dl', { class: 'tally' },
        h('div', {}, h('dt', {}, '通过'), h('dd', { class: 'ok-text' }, fmt(sum.accepted))),
        h('div', { class: sum.rejected ? 'bad' : null }, h('dt', {}, '被拒'), h('dd', {}, fmt(sum.rejected))),
        h('div', {}, h('dt', {}, '重复'), h('dd', {}, fmt(sum.duplicates))),
        h('div', {}, h('dt', {}, '新代理'), h('dd', {}, fmt(sum.new))),
        h('div', {}, h('dt', {}, '已在池中'), h('dd', {}, fmt(sum.known))),
      ),
    ),
    report.reasons.length || report.notes.length
      ? h('section', { class: 'card', 'aria-labelledby': 'h-reasons' },
        h('div', { class: 'panel-head' },
          h('div', { class: 'panel-head-left' },
            h('h3', { id: 'h-reasons' }, '被拒原因和提醒'),
            h('p', { class: 'panel-sub' }, '点击某个标签仅筛选对应行，再次点击取消筛选。'),
          ),
        ),
        reasonBar)
      : null,
    h('section', { class: 'card', 'aria-labelledby': 'h-stderr' },
      h('h3', { id: 'h-stderr' }, '标准错误输出'),
      terminalBlock('stderr', report.log || '脚本没有写日志。')),
    h('section', { class: 'card', 'aria-labelledby': 'h-rows' },
      h('div', { class: 'panel-head' },
        h('h3', { id: 'h-rows' }, '逐行解析结果'),
        report.rows.length < sum.lines
          ? h('p', { class: 'panel-sub' }, `仅展示 ${fmt(report.rows.length)} 行：优先展示被拒、重复与有提醒的行。`)
          : null),
      segmentBar,
      rowsBox),
  );
  draw();
}

function dryRow(row) {
  let result;
  if (row.status === 'rejected') {
    result = [chip(row.label, 'bad'), row.detail ? h('span', { class: 'detail' }, row.detail) : null];
  } else if (row.status === 'duplicate') {
    result = [chip('重复', 'off'), h('span', { class: 'detail' }, '和前面某一行是同一个代理，只计一次')];
  } else {
    const p = row.proxy;
    result = [
      h('span', { class: 'chips' }, chip('通过', 'ok'), h('code', { class: 'addr' }, address(p))),
      h('span', { class: 'chips' },
        p.username ? chip(`用户名 ${p.username}`, 'soft') : null,
        p.has_password ? chip('有密码', 'soft') : null,
        p.rotating ? chip('隧道', 'soft') : null,
        p.country ? chip(p.country, 'soft') : null,
        row.known == null ? null : chip(row.known ? '已在池中' : '新代理', 'soft')),
    ];
  }
  const notes = row.notes?.length
    ? h('ul', { class: 'notes' }, row.notes.map((n) => h('li', {}, h('b', {}, n.label), '：', n.text)))
    : null;
  return h('tr', {},
    h('td', { class: 'num wide', 'data-label': '行' }, row.n),
    h('td', { class: 'wide', 'data-label': '脚本输出' }, h('code', { class: 'raw' }, row.raw)),
    h('td', { class: 'wide', 'data-label': '解析结果' }, h('div', { class: 'result-cell' }, result, notes)),
  );
}

/* ---------- 代理 ---------- */

const PROXY_FILTERS = ['protocol', 'https', 'country', 'exit_ip', 'q'];
const PROXY_PARAMS = ['status', ...PROXY_FILTERS, 'sort', 'page'];

function exportProxiesButton(query = new URLSearchParams()) {
  const params = new URLSearchParams();
  for (const key of PROXY_FILTERS) {
    if (query.get(key)) params.set(key, query.get(key));
  }
  const filtered = Boolean(params.toString());
  if (query.get('sort')) params.set('sort', query.get('sort'));
  const label = h('span', {}, filtered ? '导出匹配的可用节点' : '导出可用节点');
  const button = h('button', {
    class: 'btn primary', type: 'button',
    title: '仅导出验证通过的可用节点，覆盖所有分页。TXT 文件不含账号密码。',
    onclick: async () => {
      const initial = label.textContent;
      button.disabled = true;
      label.textContent = '正在导出…';
      try {
        const response = await api(`proxies/export?${params}`, { raw: true });
        const count = Number(response.headers.get('X-Export-Count'));
        const file = await response.blob();
        if (count === 0 && !file.size) {
          notify(filtered ? '当前筛选条件下没有可用节点' : '暂无验证通过的可用节点');
          return;
        }
        if (!Number.isInteger(count) || count < 1 || !file.size || !file.type.startsWith('text/plain')) {
          throw new Error('导出内容异常，请刷新后重试');
        }
        const disposition = response.headers.get('Content-Disposition') || '';
        const filename = disposition.match(/filename="([\w-]+\.txt)"/)?.[1] || 'active-proxies.txt';
        const url = URL.createObjectURL(file);
        const link = h('a', { href: url, download: filename, hidden: true });
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 30000);
        notify(`已导出 ${fmt(count)} 个可用节点，不含账号密码`);
      } catch (error) {
        failAction(error);
      } finally {
        label.textContent = initial;
        button.disabled = false;
      }
    },
  },
    s('svg', { class: 'btn-icon', viewBox: '0 0 20 20', fill: 'none', stroke: 'currentColor',
      'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
      s('path', { d: 'M10 2v10m-4-4 4 4 4-4M3 13v3a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-3' })),
    label,
  );
  return button;
}

function proxiesHref(update = {}, base = state.listQuery) {
  const query = new URLSearchParams(base);
  for (const [key, value] of Object.entries(update)) {
    if (value) query.set(key, value);
    else query.delete(key);
  }
  if (!('page' in update)) query.delete('page');
  const text = query.toString();
  return `#/proxies${text ? `?${text}` : ''}`;
}

async function renderProxies(ctx) {
  const params = new URLSearchParams();
  for (const key of PROXY_PARAMS) {
    const value = ctx.query.get(key);
    if (value) params.set(key, value);
  }
  state.listQuery = params.toString();
  params.set('page_size', String(PAGE_SIZE));
  const data = await api(`proxies?${params}`);
  if (!ctx.current()) return;
  document.title = '代理 · 代理池管理';

  const current = (key) => ctx.query.get(key) || '';
  const hasActiveFilters = ['status', ...PROXY_FILTERS, 'sort'].some((k) => Boolean(current(k)));
  const selectField = (key, label, options) => {
    const id = `filter-${key}`;
    return h('label', { class: 'field', for: id }, h('span', {}, label),
      h('select', { id, onchange: (event) => { location.hash = proxiesHref({ [key]: event.target.value }); } },
        options.map(([value, text]) => h('option', { value, selected: current(key) === value }, text))));
  };
  const search = h('input', {
    id: 'filter-q', type: 'search', value: current('q'), placeholder: '例如 203.0.113', maxlength: 100,
    onkeydown: (e) => {
      if (e.key === 'Enter' && (e.isComposing || e.keyCode === 229)) e.preventDefault();
    },
  });

  const filters = h('section', { class: 'filter-card', 'aria-label': '筛选条件' },
    h('div', { class: 'filter-top' },
      h('nav', { class: 'segmented', 'aria-label': '按状态筛选' },
        [['', '全部'], ...STATUS_ORDER.map((st) => [st, LABELS.status[st]])].map(([value, label]) => h('a', {
          href: proxiesHref({ status: value }), 'aria-current': current('status') === value ? 'true' : null,
        }, label))),
      hasActiveFilters ? h('a', { class: 'btn quiet sm', href: '#/proxies' }, '重置筛选') : null,
    ),
    h('div', { class: 'filter-row' },
      selectField('protocol', '协议', [['', '全部'], ['http', 'http'], ['https', 'https'], ['socks4', 'socks4'], ['socks5', 'socks5']]),
      selectField('https', 'HTTPS', [['', '全部'], ['yes', '支持'], ['no', '不支持'], ['unknown', '未测']]),
      selectField('country', '标注国家', [['', '全部'], ...data.countries.map((c) => [c, c])]),
      selectField('sort', '排序方式', SORTS.map(([value, text]) => [value === 'recent' ? '' : value, text])),
      h('form', {
        class: 'inline-form', role: 'search',
        onsubmit: (event) => { event.preventDefault(); location.hash = proxiesHref({ q: search.value.trim() }); },
      },
        h('label', { class: 'field', for: 'filter-q' }, h('span', {}, '地址或出口 IP 前缀'), search),
        h('button', { class: 'btn primary', type: 'submit' }, '搜索')),
    ),
    current('exit_ip')
      ? h('div', { class: 'chips' },
        chip(`出口 IP：${current('exit_ip')}`, 's-new'),
        h('a', { class: 'btn quiet sm', href: proxiesHref({ exit_ip: '' }) }, '清除此条件'))
      : null,
  );

  const page = data.page;
  const pages = Math.max(1, Math.ceil(data.total / data.page_size));
  const from = data.total ? (page - 1) * data.page_size + 1 : 0;
  const to = Math.min(data.total, page * data.page_size);
  const rows = data.items.map((p) => h('tr', {},
    h('th', { scope: 'row' },
      h('a', { class: 'addr', href: `#/proxies/${p.id}` }, h('code', {}, address(p))),
      p.username || p.rotating
        ? h('span', { class: 'chips sub-line' }, p.username ? chip('需认证', 'soft') : null, p.rotating ? chip('隧道', 'soft') : null)
        : null),
    h('td', { 'data-label': '状态' }, statusChip(p.status),
      p.fail_streak && p.status !== 'active' ? h('span', { class: 'sub-line' }, `连败 ${p.fail_streak} 次`) : null),
    h('td', { 'data-label': 'HTTPS' }, httpsLabel(p.https)),
    h('td', { 'data-label': '出口 IP' }, p.exit_ip ? h('code', {}, p.exit_ip) : h('span', { class: 'muted' }, '—'),
      p.exit_ip && p.exit_ip !== p.host ? h('span', { class: 'sub-line' }, '与入口不同') : null),
    h('td', { 'data-label': '国家' }, p.country ? chip(p.country, 'soft') : h('span', { class: 'muted' }, '—')),
    h('td', { class: 'num', 'data-label': '延迟' }, latencyEl(p.latency_ms)),
    h('td', { class: 'num', 'data-label': '成功率' }, pct(p.success_rate)),
    h('td', { class: 'nowrap', 'data-label': '上次检查' }, timeEl(p.last_check_at)),
    h('td', { class: 'nowrap', 'data-label': '下次检查' }, nextCheck(p)),
  ));

  const tableSection = rows.length
    ? h('section', { class: 'table-card' },
      h('div', { class: 'table-toolbar', role: 'status' },
        h('span', {}, `共 ${fmt(data.total)} 个代理，当前显示第 ${fmt(from)} – ${fmt(to)} 个`),
        h('span', { class: 'num' }, `第 ${fmt(page)} / ${fmt(pages)} 页`),
      ),
      h('div', { class: 'table-wrap' }, table('stack',
        ['代理地址', '状态', 'HTTPS', '出口 IP', '国家', ['延迟', 'num'], ['成功率', 'num'], '上次检查', '下次检查'], rows)),
      pages > 1
        ? h('div', { class: 'table-footer' },
          h('span', { class: 'panel-sub' }, `每页 ${PAGE_SIZE} 条`),
          h('nav', { class: 'pager', 'aria-label': '分页' },
            page > 1 ? h('a', { class: 'btn sm', href: proxiesHref({ page: String(page - 1) }) }, '← 上一页') : h('button', { class: 'btn sm', type: 'button', disabled: true }, '← 上一页'),
            h('span', { class: 'muted num' }, `${fmt(page)} / ${fmt(pages)}`),
            page < pages ? h('a', { class: 'btn sm', href: proxiesHref({ page: String(page + 1) }) }, '下一页 →') : h('button', { class: 'btn sm', type: 'button', disabled: true }, '下一页 →'),
          ))
        : null,
    )
    : h('div', { class: 'card empty-state' },
      h('p', {}, '没有符合当前筛选条件的代理。'),
      h('a', { class: 'btn', href: '#/proxies' }, '清除所有条件'),
    );

  fill(els.view,
    pageHead('代理节点', '点击地址查看检查历史。导出仅包含当前可用的节点，覆盖所有分页。', exportProxiesButton(params)),
    filters,
    tableSection,
  );
}

function nextCheck(p) {
  if (p.status === 'banned') return h('span', { class: 'muted' }, '不再检查');
  if (p.next_check_at == null) return '—';
  if (p.next_check_at <= nowS()) return h('span', { class: 'bad-text' }, '已到期');
  return timeEl(p.next_check_at);
}

async function renderProxyDetail(ctx, id) {
  const data = await api(`proxies/${id}`);
  if (!ctx.current()) return;
  const p = data.proxy;
  const addr = address(p);
  document.title = `${p.host}:${p.port} · 代理池管理`;
  const path = `proxies/${p.id}`;

  const recheck = h('button', {
    class: 'btn primary', type: 'button', disabled: p.status === 'banned',
    onclick: () => act(recheck, `${path}/recheck`),
  }, '立即复查');
  const ban = p.status === 'banned'
    ? h('button', { class: 'btn', type: 'button', onclick: () => act(ban, `${path}/unban`) }, '解除拉黑')
    : h('button', {
      class: 'btn danger', type: 'button',
      onclick: async () => {
        const reason = await askBanReason(addr);
        if (reason != null) await act(ban, `${path}/ban`, { reason });
      },
    }, '拉黑');

  const checks = data.checks;
  const ok = checks.filter((c) => c.result === 'ok').length;
  const failed = checks.filter((c) => c.result === 'failed').length;
  const tampered = checks.filter((c) => c.result === 'tampered').length;
  const sameExit = data.same_exit_ip
    ? h('a', { class: 'sub-line', href: proxiesHref({ exit_ip: p.exit_ip }, '') }, `还有 ${fmt(data.same_exit_ip)} 个代理共用此出口`)
    : null;

  els.view.replaceChildren(
    h('a', { class: 'back', href: `#/proxies${state.listQuery ? `?${state.listQuery}` : ''}` }, '← 返回代理列表'),
    h('section', { class: 'detail-card' },
      h('div', { class: 'panel-head-left' },
        h('div', { class: 'detail-head' }, h('h1', {}, addr), statusChip(p.status), copyButton(addr)),
        p.ban_reason ? h('p', { class: 'bad-text' }, p.ban_reason) : null),
      h('div', { class: 'actions' }, recheck, ban),
    ),
    h('section', { class: 'card', 'aria-label': '代理属性' },
      h('dl', { class: 'facts' },
        fact('出口 IP', p.exit_ip ? [h('code', {}, p.exit_ip), sameExit] : '尚未测出'),
        fact('HTTPS', httpsText(p.https)),
        fact('最近延迟', latencyEl(p.latency_ms)),
        fact('历史成功率', pct(p.success_rate)),
        fact('连续失败', `${fmt(p.fail_streak)} 次`, p.fail_streak > 0 ? 'bad' : null),
        fact('冷却档位', p.cool_level ? `第 ${p.cool_level} 档` : '—'),
        fact('上次检查', timeEl(p.last_check_at)),
        fact('下次检查', nextCheck(p)),
        fact('上次可用', timeEl(p.last_ok_at)),
        fact('首次发现', timeEl(p.first_seen_at)),
        fact('最近被来源列出', timeEl(p.last_seen_at)),
        fact('来源标注', [p.country || '未标国家', p.anonymity ? ` · ${p.anonymity}` : '']),
        p.username ? fact('用户名', h('code', {}, p.username)) : null,
        p.has_password ? fact('密码', '已保存，不在界面明文展示') : null,
        p.rotating ? fact('类型', '隧道代理（每次请求换出口）') : null,
      ),
    ),
    h('section', { class: 'card', 'aria-labelledby': 'h-tiles' },
      h('div', { class: 'panel-head' },
        h('h2', { id: 'h-tiles' }, `最近 ${fmt(checks.length)} 次检查状态`),
        h('p', { class: 'tile-legend' },
          h('span', {}, h('i', { class: 'seg-active' }), `通过 ${ok}`),
          h('span', {}, h('i', { class: 'seg-banned' }), `失败 ${failed}`),
          h('span', {}, h('i', { class: 'seg-tampered' }), `篡改 ${tampered}`))),
      checks.length
        ? h('div', { role: 'img', 'aria-label': `从左到右由旧到新，通过 ${ok} 次，未通过 ${checks.length - ok} 次` },
          h('ol', { class: 'tiles', 'aria-hidden': 'true' }, [...checks].reverse().map((c) => h('li', {
            class: `t-${c.result}`, title: `${absolute(c.checked_at)} · ${LABELS.check[c.result] || c.result}`,
          }))))
        : h('p', { class: 'muted' }, '还没有检查记录。'),
    ),
    h('div', { class: 'split' },
      h('section', { class: 'card', 'aria-labelledby': 'h-sources' },
        h('h2', { id: 'h-sources' }, '列出它的来源'),
        data.sources.length
          ? h('div', { class: 'table-wrap' }, table('', ['来源', '首次列出', '最近列出'], data.sources.map((src) => h('tr', {},
            h('th', { scope: 'row' }, h('code', {}, src.source)),
            h('td', { 'data-label': '首次列出' }, timeEl(src.first_seen_at)),
            h('td', { 'data-label': '最近列出' }, timeEl(src.last_seen_at))))))
          : h('p', { class: 'muted' }, '没有来源记录。')),
      h('section', { class: 'card', 'aria-labelledby': 'h-cooldowns' },
        h('div', { class: 'panel-head-left' },
          h('h2', { id: 'h-cooldowns' }, '按域名暂停'),
          h('p', { class: 'panel-sub' }, '爬虫回报 blocked 后仅对该域名暂停，其余域名不受影响。'),
        ),
        data.cooldowns.length
          ? h('div', { class: 'table-wrap' }, table('', ['域名', '暂停至', '原因'], data.cooldowns.map((c) => h('tr', {},
            h('th', { scope: 'row' }, h('code', {}, c.domain)),
            h('td', { 'data-label': '暂停至' }, timeEl(c.until, `${clock(c.until)}（${relative(c.until)}）`)),
            h('td', { 'data-label': '原因' }, c.reason || '—')))))
          : h('p', { class: 'muted' }, '当前没有被暂停的域名。')),
    ),
    h('section', { class: 'card', 'aria-labelledby': 'h-checks' },
      h('h2', { id: 'h-checks' }, '检查明细记录'),
      checksTable(checks)),
  );
}

function checksTable(checks) {
  if (!checks.length) return h('p', { class: 'muted' }, '还没有检查记录。验证流程会按下次检查时间自动处理。');
  const box = h('div', { class: 'panel' });
  let limit = 30;
  const draw = () => {
    const rows = checks.slice(0, limit).map((c) => h('tr', {},
      h('td', { class: 'nowrap', 'data-label': '时间' }, timeEl(c.checked_at, absolute(c.checked_at))),
      h('td', { 'data-label': '结果' }, chip(LABELS.check[c.result] || c.result, c.result === 'ok' ? 'ok' : 'bad')),
      h('td', { 'data-label': '未通过步骤' }, c.stage ? LABELS.stage[c.stage] || c.stage : '—'),
      h('td', { class: 'num', 'data-label': '延迟' }, latencyEl(c.latency_ms)),
      h('td', { 'data-label': '出口 IP' }, c.exit_ip ? h('code', {}, c.exit_ip) : '—'),
      h('td', { 'data-label': 'HTTPS' }, httpsLabel(c.https)),
      h('td', { class: c.detail ? 'wide' : null, 'data-label': '说明' }, c.detail || '—'),
      h('td', { 'data-label': '触发' }, LABELS.trigger[c.trigger] || c.trigger || '—'),
    ));
    fill(box,
      h('div', { class: 'table-card' }, h('div', { class: 'table-wrap' }, table('stack',
        ['时间', '结果', '未通过步骤', ['延迟', 'num'], '出口 IP', 'HTTPS', '说明', '触发'], rows))),
      checks.length > limit
        ? h('div', {}, h('button', { class: 'btn', type: 'button', onclick: () => { limit = checks.length; draw(); } },
          `显示全部 ${checks.length} 条`))
        : null,
    );
  };
  draw();
  return box;
}

function askBanReason(label) {
  return new Promise((resolve) => {
    const input = h('input', { id: 'ban-reason', type: 'text', maxlength: 200, placeholder: '例如：给目标网站返回过广告页' });
    const form = h('form', { class: 'dialog-form', method: 'dialog' },
      h('h2', { id: 'dialog-title' }, `拉黑 ${label}`),
      h('p', { class: 'panel-sub' }, '拉黑后不再检查，也不再提供给爬虫使用。来源再次列出它也不会自动恢复，需要在此手动解除。'),
      h('label', { class: 'field', for: 'ban-reason' }, h('span', {}, '拉黑原因（选填）'), input),
      h('div', { class: 'dialog-actions' },
        h('button', { class: 'btn', type: 'button', onclick: () => els.dialog.close('cancel') }, '取消'),
        h('button', { class: 'btn danger-fill', type: 'submit', value: 'ok' }, '确认拉黑')),
    );
    els.dialog.replaceChildren(form);
    els.dialog.returnValue = '';
    els.dialog.addEventListener('close', () => {
      resolve(els.dialog.returnValue === 'ok' ? input.value.trim() : null);
    }, { once: true });
    els.dialog.showModal();
    input.focus();
  });
}

/* ---------- 启动 ---------- */

function doLogout() {
  sessionStorage.removeItem(TOKEN_KEY);
  renderLogin();
}

document.getElementById('refresh').addEventListener('click', () => route({ refresh: true }));
document.getElementById('logout').addEventListener('click', doLogout);
document.getElementById('logout-side').addEventListener('click', doLogout);
window.addEventListener('hashchange', () => route());
route();
