/* ============================================================================
 * xianyu-hub Embedded Web Management Console
 * Zero external dependencies · REST /api/v1/* + WebSocket /ws/events
 * ============================================================================ */
(() => {
  'use strict';

  const TOKEN_KEY = 'xianyu_admin_token';
  const THEME_KEY = 'xianyu_theme';

  const state = {
    view: 'dashboard',
    token: localStorage.getItem(TOKEN_KEY),
    ws: null,
    wsRetryTimer: null,
    // Cached server data
    overview: null,
    accounts: [],
    cardGroups: [],
    bindings: [],
    rules: [],
    knowledge: [],
    conversations: [],
    orders: [],
    alerts: [],
    // View sub-state
    rulesTab: 'rules',       // rules | knowledge | conversations
    orderFilter: 'all',      // all | attention | manual_intervention_required | completed | awaiting_confirmation
    orderAccountId: '',
    selectedMockAccountId: null,
    mockOutbox: null,
    mockPollTimer: null,
    qrCapabilities: null,
    qrPollTimer: null,
  };

  // --------------------------------------------------------------------------
  // Utilities & Escaping
  // --------------------------------------------------------------------------
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function esc(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtTime(ms) {
    if (!ms) return '-';
    const d = new Date(ms);
    if (Number.isNaN(d.getTime())) return '-';
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function toast(msg, kind = 'info') {
    const stack = $('#toast-stack');
    const el = document.createElement('div');
    el.className = `toast toast-${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      setTimeout(() => el.remove(), 220);
    }, 3600);
  }

  function accountName(id) {
    const found = state.accounts.find((a) => a.id === id);
    return found ? `${found.name} (#${id})` : `#${id}`;
  }

  function groupName(id) {
    const found = state.cardGroups.find((g) => g.id === id);
    return found ? found.name : `分组 #${id}`;
  }

  function statusPill(status) {
    const map = {
      online: ['在线', 'pill-success'],
      connecting: ['连接中', 'pill-info'],
      reconnecting: ['重连中', 'pill-warn'],
      paused: ['已暂停', 'pill-muted'],
      risk_paused: ['风控熔断', 'pill-danger'],
      offline: ['离线', 'pill-muted'],
      disabled: ['已禁用', 'pill-muted'],
      // Order statuses
      completed: ['已完成', 'pill-success'],
      paid: ['已付款', 'pill-info'],
      awaiting_confirmation: ['待买家确认', 'pill-warn'],
      key_allocated: ['已锁卡密', 'pill-info'],
      message_sent: ['消息已发', 'pill-info'],
      shipment_confirmed: ['已确认发货', 'pill-success'],
      delivery_failed: ['发货失败', 'pill-danger'],
      retry_pending: ['等待重试', 'pill-warn'],
      manual_intervention_required: ['需人工介入', 'pill-danger'],
      cancelled: ['已取消', 'pill-muted'],
      refunded: ['已退款', 'pill-muted'],
      // Card statuses
      available: ['可用', 'pill-success'],
      allocated: ['已锁定', 'pill-warn'],
      delivered: ['已发出', 'pill-info'],
      voided: ['已作废', 'pill-muted'],
    };
    const [label, cls] = map[status] || [status || '-', 'pill-muted'];
    return `<span class="pill ${cls}">${esc(label)}</span>`;
  }

  function sourceLabel(src) {
    return ({ card_pool: '卡密池', fixed: '固定内容', external_api: '外部 API' })[src] || src || '-';
  }

  // --------------------------------------------------------------------------
  // HTTP API Client (Auto Bearer Token + 401 Prompt)
  // --------------------------------------------------------------------------
  async function api(path, options = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const token = options.overrideToken !== undefined ? options.overrideToken : state.token;
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    if (res.status === 401 && !options.suppressAuthModal) {
      openAuthModal('鉴权失败或 ADMIN_TOKEN 已过期，请重新输入');
      throw new Error('Unauthorized (401)');
    }

    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }

    if (!res.ok) {
      const msg = (data && data.error && data.error.message) || (typeof data === 'string' && data) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  // --------------------------------------------------------------------------
  // Auth Modal (localStorage ADMIN_TOKEN)
  // --------------------------------------------------------------------------
  function openAuthModal(errMsg = '') {
    $('#auth-token-input').value = state.token || '';
    const errEl = $('#auth-error');
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove('hidden');
    } else {
      errEl.classList.add('hidden');
    }
    $('#auth-backdrop').classList.remove('hidden');
    setTimeout(() => $('#auth-token-input').focus(), 40);
  }

  function closeAuthModal() {
    $('#auth-backdrop').classList.add('hidden');
  }

  async function verifyAndEnter(candidateToken, isSkip = false) {
    const errEl = $('#auth-error');
    errEl.classList.add('hidden');
    try {
      await api('/api/v1/stats/overview', {
        overrideToken: candidateToken,
        suppressAuthModal: true,
      });
      state.token = candidateToken;
      localStorage.setItem(TOKEN_KEY, candidateToken);
      closeAuthModal();
      toast(isSkip ? '已以本地无鉴权模式连接' : 'ADMIN_TOKEN 验证成功并已保存', 'success');
      connectWebSocket();
      await refreshCurrentView();
    } catch (e) {
      errEl.textContent = isSkip
        ? '服务端已开启 ADMIN_TOKEN 保护，无法跳过，请输入正确 Token。'
        : `验证失败：${e.message}`;
      errEl.classList.remove('hidden');
    }
  }

  // --------------------------------------------------------------------------
  // Real-time WebSocket (/ws/events)
  // --------------------------------------------------------------------------
  function setWsUi(kind, text) {
    const dot = $('#ws-dot');
    dot.className = `dot dot-${kind}`;
    $('#ws-label').textContent = text;
  }

  function connectWebSocket() {
    if (state.ws) {
      try { state.ws.close(); } catch (_) {}
      state.ws = null;
    }
    clearTimeout(state.wsRetryTimer);

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const qs = state.token ? `?token=${encodeURIComponent(state.token)}` : '';
    const url = `${proto}//${location.host}/ws/events${qs}`;
    setWsUi('warn', 'WS 连接中...');

    const ws = new WebSocket(url);
    state.ws = ws;

    ws.onopen = () => setWsUi('online', 'WS 实时推送中');

    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.type === 'account_status_changed') {
        const isRisk = msg.status === 'risk_paused';
        toast(
          `账号 [${msg.account_name}] 状态变更：${msg.status}${msg.reason ? ` (${msg.reason})` : ''}`,
          isRisk ? 'danger' : 'info'
        );
        refreshCurrentView(true);
      } else if (msg.type === 'delivery_completed') {
        toast(`订单 ${msg.order_id} 自动发货完成（${msg.key_count} 条）`, 'success');
        refreshCurrentView(true);
      } else if (msg.type === 'chat_replied') {
        if (state.view === 'mock') refreshMockOutbox();
      }
    };

    ws.onclose = () => {
      setWsUi('muted', 'WS 重连中...');
      state.wsRetryTimer = setTimeout(connectWebSocket, 3500);
    };
    ws.onerror = () => {
      try { ws.close(); } catch (_) {}
    };
  }

  // --------------------------------------------------------------------------
  // Modal Helper
  // --------------------------------------------------------------------------
  function showModal({ title, bodyHtml, footerHtml = '', size = '', onMount = null }) {
    const box = $('#modal-box');
    box.className = `modal ${size}`;
    $('#modal-title').textContent = title;
    $('#modal-body').innerHTML = bodyHtml;
    $('#modal-footer').innerHTML = footerHtml;
    $('#modal-backdrop').classList.remove('hidden');
    if (onMount) onMount(box);
  }

  function stopQrPolling() {
    if (state.qrPollTimer) {
      clearInterval(state.qrPollTimer);
      state.qrPollTimer = null;
    }
  }

  function closeModal() {
    stopQrPolling();
    $('#modal-backdrop').classList.add('hidden');
  }

  // --------------------------------------------------------------------------
  // Navigation & Global Refresh
  // --------------------------------------------------------------------------
  const VIEW_META = {
    dashboard: ['仪表盘', '在线账号数、今日自动发货、库存预警与异常待处理订单总览'],
    accounts: ['账号管理', '新增/启停/编辑闲鱼账号、切换 Web/Mock 协议、代理与风控日志'],
    cards: ['卡密仓库', '卡密分组、批量去重导入、打码明细与商品 SKU 发货绑定'],
    rules: ['自动回复 & AI', '商品专属规则、关键词/正则、轻量 RAG 知识库与 AI 开关控制'],
    orders: ['订单与发货', '自动发货流水状态机、审计时间线与异常订单一键手动补发'],
    mock: ['Mock 调试台', '本地模拟买家聊天、付款、并发重复推送、发卡故障与风控熔断'],
  };

  function setView(view) {
    state.view = view;
    clearInterval(state.mockPollTimer);
    $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    const [title, sub] = VIEW_META[view] || ['控制台', ''];
    $('#page-title').textContent = title;
    $('#page-sub').textContent = sub;
    $('#sidebar').classList.remove('open');
    refreshCurrentView();
    if (view === 'mock') {
      state.mockPollTimer = setInterval(() => {
        if (state.view === 'mock' && state.selectedMockAccountId) refreshMockOutbox(true);
      }, 2500);
    }
  }

  function updateBadges() {
    const ov = state.overview;
    if (!ov) return;
    const setBadge = (id, count) => {
      const el = $(id);
      if (count > 0) {
        el.textContent = count > 99 ? '99+' : String(count);
        el.classList.remove('hidden');
      } else {
        el.classList.add('hidden');
      }
    };
    setBadge('#badge-alerts', ov.unacknowledged_alerts || 0);
    setBadge('#badge-risk', (ov.accounts_summary && ov.accounts_summary.risk_paused) || 0);
    setBadge('#badge-orders', (ov.manual_intervention_orders || 0) + (ov.retry_pending_orders || 0));
    const lowCount = (ov.card_stocks || []).filter((s) => s.available <= s.low_stock_threshold).length;
    setBadge('#badge-lowstock', lowCount);
  }

  async function refreshCurrentView(silent = false) {
    try {
      const health = await api('/healthz', { suppressAuthModal: true }).catch(() => null);
      if (health) {
        $('#server-meta').textContent = `${health.db_kind.toUpperCase()} · v${health.version}`;
      }

      // 始终同步 overview 与账号/分组摘要以保持侧边栏徽章与下拉列表实时准确
      const [overview, accounts, cardGroups] = await Promise.all([
        api('/api/v1/stats/overview'),
        api('/api/v1/accounts'),
        api('/api/v1/card-groups'),
      ]);
      state.overview = overview;
      state.accounts = accounts;
      state.cardGroups = cardGroups;
      updateBadges();

      if (state.view === 'dashboard') {
        const [attentionOrders, alerts] = await Promise.all([
          api('/api/v1/orders?attention=true&limit=20'),
          api('/api/v1/alerts?unacknowledged=true&limit=20'),
        ]);
        state.orders = attentionOrders;
        state.alerts = alerts;
        renderDashboard();
      } else if (state.view === 'accounts') {
        renderAccounts();
      } else if (state.view === 'cards') {
        state.bindings = await api('/api/v1/bindings');
        renderCards();
      } else if (state.view === 'rules') {
        const [rules, knowledge, conversations] = await Promise.all([
          api('/api/v1/rules'),
          api('/api/v1/knowledge'),
          api('/api/v1/conversations'),
        ]);
        state.rules = rules;
        state.knowledge = knowledge;
        state.conversations = conversations;
        renderRules();
      } else if (state.view === 'orders') {
        const qs = new URLSearchParams({ limit: '100' });
        if (state.orderFilter === 'attention') {
          qs.set('attention', 'true');
        } else if (state.orderFilter !== 'all') {
          qs.set('status', state.orderFilter);
        }
        if (state.orderAccountId) qs.set('account_id', state.orderAccountId);
        state.orders = await api(`/api/v1/orders?${qs.toString()}`);
        renderOrders();
      } else if (state.view === 'mock') {
        const mocks = state.accounts.filter((a) => a.protocol_kind === 'mock');
        if (!state.selectedMockAccountId || !mocks.some((m) => m.id === state.selectedMockAccountId)) {
          state.selectedMockAccountId = mocks.length ? mocks[0].id : null;
        }
        if (state.selectedMockAccountId) {
          state.mockOutbox = await api(`/api/v1/mock/accounts/${state.selectedMockAccountId}/outbox`).catch(() => null);
        } else {
          state.mockOutbox = null;
        }
        renderMockConsole();
      }
    } catch (e) {
      if (!silent && !String(e.message).includes('401')) {
        toast(`加载失败：${e.message}`, 'danger');
      }
    }
  }

  // ==========================================================================
  // VIEW 1: 仪表盘
  // ==========================================================================
  function renderDashboard() {
    const ov = state.overview;
    const sum = ov.accounts_summary;
    const lowGroups = state.cardGroups.filter((g) => g.stock.available <= g.low_stock_threshold);
    const attentionTotal = ov.manual_intervention_orders + ov.retry_pending_orders;

    const accountsRows = state.accounts.length
      ? state.accounts.map((a) => `
          <tr>
            <td><strong>${esc(a.name)}</strong> <span class="muted mono">#${a.id}</span></td>
            <td><span class="pill ${a.protocol_kind === 'mock' ? 'pill-info' : 'pill-muted'}">${esc(a.protocol_kind)}</span></td>
            <td>${statusPill(a.status)}${a.status_reason ? `<div class="muted" style="font-size:11.5px;margin-top:2px">${esc(a.status_reason)}</div>` : ''}</td>
            <td class="mono muted">${esc(a.proxy_safe)}</td>
            <td class="actions-cell">
              ${a.status === 'online'
                ? `<button class="btn btn-secondary btn-sm" data-acc-pause="${a.id}">暂停</button>`
                : `<button class="btn btn-primary btn-sm" data-acc-start="${a.id}">${a.status === 'risk_paused' ? '解除并启动' : '启动'}</button>`}
            </td>
          </tr>`).join('')
      : `<tr><td colspan="5" class="empty-box">暂无账号，请前往「账号管理」新增或在「Mock 调试台」一键初始化。</td></tr>`;

    const stockCards = state.cardGroups.length
      ? state.cardGroups.map((g) => {
          const isLow = g.stock.available <= g.low_stock_threshold;
          const total = Math.max(1, g.stock.available + g.stock.allocated + g.stock.delivered);
          const pct = Math.min(100, Math.round((g.stock.available / total) * 100));
          return `
            <div style="padding:10px 0;border-bottom:1px solid var(--border)">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <div>
                  <strong>${esc(g.name)}</strong>
                  ${isLow ? `<span class="pill pill-danger" style="margin-left:6px">低库存预警</span>` : ''}
                </div>
                <div class="num">
                  <strong class="${isLow ? 'text-danger' : 'text-success'}">${g.stock.available}</strong>
                  <span class="muted"> / 阈值 ${g.low_stock_threshold}（已发 ${g.stock.delivered}）</span>
                </div>
              </div>
              <div class="stock-bar"><div class="stock-fill ${isLow ? 'low' : ''}" style="width:${pct}%"></div></div>
            </div>`;
        }).join('')
      : `<div class="empty-box">暂无卡密分组</div>`;

    const attentionRows = state.orders.length
      ? state.orders.map((o) => `
          <tr>
            <td class="mono">${esc(o.order_id)}</td>
            <td>${esc(accountName(o.account_id))}</td>
            <td>${statusPill(o.status)}</td>
            <td class="muted" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(o.last_error || '')}">${esc(o.last_error || '-')}</td>
            <td><button class="btn btn-primary btn-sm" data-order-retry="${esc(o.order_id)}">手动补发</button></td>
          </tr>`).join('')
      : `<tr><td colspan="5" class="empty-box">当前无异常待处理订单 ✓</td></tr>`;

    const alertItems = state.alerts.length
      ? state.alerts.map((al) => `
          <div class="alert-item">
            <div>
              <div class="alert-title">
                <span class="pill ${al.level === 'critical' ? 'pill-danger' : al.level === 'warning' ? 'pill-warn' : 'pill-info'}">${esc(al.level.toUpperCase())}</span>
                <span style="margin-left:6px">${esc(al.title)}</span>
              </div>
              <div class="alert-content">${esc(al.content)}</div>
              <div class="muted" style="font-size:11px;margin-top:4px">${fmtTime(al.created_at)} · 分类：${esc(al.category)}</div>
            </div>
            <button class="btn btn-secondary btn-sm" data-alert-ack="${al.id}">确认已读</button>
          </div>`).join('')
      : `<div class="empty-box">暂无未确认告警 ✓</div>`;

    $('#content').innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card" data-jump="accounts">
          <div class="kpi-label">在线账号 / 总托管</div>
          <div class="kpi-value num"><span class="text-success">${sum.online}</span> <span class="muted" style="font-size:18px">/ ${state.accounts.length}</span></div>
          <div class="kpi-sub">风控熔断：<strong class="${sum.risk_paused > 0 ? 'text-danger' : ''}">${sum.risk_paused}</strong> · 暂停：${sum.paused}</div>
        </div>
        <div class="kpi-card" data-jump="orders">
          <div class="kpi-label">今日自动发货</div>
          <div class="kpi-value num">${ov.today_delivered_orders} <span class="muted" style="font-size:15px">单</span></div>
          <div class="kpi-sub">累计发出卡密 <strong>${ov.today_delivered_keys}</strong> 条 · 今日失败 ${ov.today_failed_orders} 单</div>
        </div>
        <div class="kpi-card" data-jump="cards">
          <div class="kpi-label">库存预警分组</div>
          <div class="kpi-value num ${lowGroups.length > 0 ? 'text-danger' : 'text-success'}">${lowGroups.length}</div>
          <div class="kpi-sub">共 ${state.cardGroups.length} 个卡密池分组</div>
        </div>
        <div class="kpi-card" id="kpi-attention">
          <div class="kpi-label">异常待处理订单</div>
          <div class="kpi-value num ${attentionTotal > 0 ? 'text-danger' : 'text-success'}">${attentionTotal}</div>
          <div class="kpi-sub">需人工介入 ${ov.manual_intervention_orders} · 待自动重试 ${ov.retry_pending_orders}</div>
        </div>
      </div>

      <div class="grid-2">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">账号实时在线状态</h2>
            <button class="btn btn-ghost btn-sm" data-jump="accounts">管理全部 →</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>账号</th><th>协议</th><th>状态</th><th>出口代理</th><th>操作</th></tr></thead>
              <tbody>${accountsRows}</tbody>
            </table>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">卡密库存监控与预警</h2>
            <button class="btn btn-ghost btn-sm" data-jump="cards">进入仓库 →</button>
          </div>
          <div class="card-body">${stockCards}</div>
        </section>
      </div>

      <div class="grid-2">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">异常待处理订单提醒</h2>
            <button class="btn btn-secondary btn-sm" id="btn-dash-reconcile">立即执行补偿扫描</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>订单号</th><th>账号</th><th>状态</th><th>失败原因</th><th>操作</th></tr></thead>
              <tbody>${attentionRows}</tbody>
            </table>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">未确认风控与系统告警（${state.alerts.length}）</h2>
          </div>
          <div>${alertItems}</div>
        </section>
      </div>
    `;

    $$('[data-jump]').forEach((el) => el.addEventListener('click', () => setView(el.dataset.jump)));
    $('#kpi-attention').addEventListener('click', () => {
      state.orderFilter = 'attention';
      setView('orders');
    });
    $('#btn-dash-reconcile').addEventListener('click', triggerReconcile);
    bindAccountQuickActions();
    bindOrderRetryButtons();
    bindAlertAckButtons();
  }

  // ==========================================================================
  // VIEW 2: 账号管理
  // ==========================================================================
  function renderAccounts() {
    const rows = state.accounts.length
      ? state.accounts.map((a) => `
          <tr>
            <td>
              <div><strong>${esc(a.name)}</strong> ${a.nick ? `<span class="pill pill-muted" style="margin-left:4px">${esc(a.nick)}</span>` : ''} <span class="muted mono">#${a.id}</span></div>
              <div class="muted mono" style="font-size:11.5px">${a.xianyu_user_id ? `UID: ${esc(a.xianyu_user_id)}` : '未识别 UID'} · ${a.has_cookie ? '已配置 Cookie' : '<span class="text-warn">未填 Cookie</span>'}</div>
            </td>
            <td><span class="pill ${a.protocol_kind === 'mock' ? 'pill-info' : 'pill-muted'}">${esc(a.protocol_kind)}</span></td>
            <td>
              ${statusPill(a.status)}
              ${a.status_reason ? `<div class="muted" style="font-size:11.5px;margin-top:3px;max-width:210px">${esc(a.status_reason)}</div>` : ''}
            </td>
            <td>
              <div class="mono" style="font-size:12px">${esc(a.proxy_safe)}</div>
              <div class="muted" style="font-size:11.5px">限流 ${a.rate_limit_per_min}/min · 回复 ${a.reply_delay_min_ms}~${a.reply_delay_max_ms}ms</div>
            </td>
            <td>
              <div style="display:flex;gap:4px;flex-wrap:wrap">
                <button class="toggle-chip ${a.auto_delivery_enabled ? 'on' : ''}" data-acc-toggle="auto_delivery_enabled" data-id="${a.id}" data-val="${a.auto_delivery_enabled}">自动发货</button>
                <button class="toggle-chip ${a.auto_reply_enabled ? 'on' : ''}" data-acc-toggle="auto_reply_enabled" data-id="${a.id}" data-val="${a.auto_reply_enabled}">自动回复</button>
                <button class="toggle-chip ${a.ai_enabled ? 'on' : ''}" data-acc-toggle="ai_enabled" data-id="${a.id}" data-val="${a.ai_enabled}">AI客服</button>
              </div>
            </td>
            <td class="actions-cell">
              ${a.status === 'online'
                ? `<button class="btn btn-secondary btn-sm" data-acc-pause="${a.id}">暂停</button>`
                : `<button class="btn btn-primary btn-sm" data-acc-start="${a.id}">${a.status === 'risk_paused' ? '恢复上线' : '启动'}</button>`}
              <button class="btn btn-secondary btn-sm" data-acc-edit="${a.id}">编辑</button>
              <button class="btn btn-secondary btn-sm" data-acc-items="${a.id}">商品配置</button>
              <button class="btn btn-secondary btn-sm" data-acc-logs="${a.id}">风控日志</button>
              <button class="btn btn-ghost btn-sm text-danger" data-acc-del="${a.id}">删除</button>
            </td>
          </tr>`).join('')
      : `<tr><td colspan="6" class="empty-box">暂无账号，点击右上角「+ 新增账号」开始托管。</td></tr>`;

    $('#content').innerHTML = `
      <div class="toolbar">
        <div class="toolbar-group muted">共 <strong>${state.accounts.length}</strong> 个账号（Cookie 与代理密码均经 AES-256-GCM 静态加密存储）</div>
        <div class="toolbar-group">
          <button class="btn btn-primary" id="btn-new-account">+ 新增账号</button>
        </div>
      </div>

      <section class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>账号与凭据</th>
                <th>协议</th>
                <th>实时状态</th>
                <th>隔离代理与频控</th>
                <th>业务开关（点击切换）</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
    `;

    $('#btn-new-account').addEventListener('click', () => openAccountModal(null));
    bindAccountQuickActions();
    $$('[data-acc-edit]').forEach((b) => b.addEventListener('click', () => {
      const acc = state.accounts.find((x) => x.id === Number(b.dataset.accEdit));
      if (acc) openAccountModal(acc);
    }));
    $$('[data-acc-items]').forEach((b) => b.addEventListener('click', () => openAccountItemsModal(Number(b.dataset.accItems))));
    $$('[data-acc-logs]').forEach((b) => b.addEventListener('click', () => openAccountAlertsModal(Number(b.dataset.accLogs))));
    $$('[data-acc-del]').forEach((b) => b.addEventListener('click', async () => {
      const id = Number(b.dataset.accDel);
      if (!confirm(`确定停止并删除账号 #${id} 吗？（若存在关联订单流水，系统将拒绝删除以保护审计记录）`)) return;
      try {
        await api(`/api/v1/accounts/${id}`, { method: 'DELETE' });
        toast(`账号 #${id} 已删除`, 'success');
        refreshCurrentView();
      } catch (e) { toast(`删除失败：${e.message}`, 'danger'); }
    }));
    $$('[data-acc-toggle]').forEach((b) => b.addEventListener('click', async () => {
      const id = Number(b.dataset.id);
      const field = b.dataset.accToggle;
      const next = b.dataset.val !== 'true';
      try {
        await api(`/api/v1/accounts/${id}`, { method: 'PATCH', body: { [field]: next } });
        toast('开关已热更新', 'success');
        refreshCurrentView();
      } catch (e) { toast(`更新失败：${e.message}`, 'danger'); }
    }));
  }

  async function openAccountModal(acc) {
    const isEdit = !!acc;
    stopQrPolling();

    // 查询后端扫码 Sidecar 启用状态
    const caps = await api('/api/v1/qr/capabilities').catch(() => ({
      sidecar_enabled: false,
      refresher_kind: 'manual',
      mock_qr_supported: true,
    }));
    state.qrCapabilities = caps;

    let qrTicket = null;
    let qrNick = null;
    let qrUid = null;
    let activeSessionToken = null;
    let activeQrMode = null;
    let activeExpiresAt = 0;

    showModal({
      title: isEdit ? `编辑账号：${acc.name} (#${acc.id})` : '新增闲鱼账号（支持扫码自动获取凭据）',
      size: 'modal-lg',
      bodyHtml: `
        <form id="acc-form">
          <div class="field-row">
            <div class="field">
              <label>账号备注名 * <span class="muted" style="font-weight:400">（扫码后可自动填充昵称）</span></label>
              <input name="name" id="acc-name-input" type="text" required value="${esc(acc ? acc.name : '')}" placeholder="如：主力虚拟卡店（扫码可自动回填）" />
            </div>
            <div class="field">
              <label>协议模式</label>
              <select name="protocol_kind" id="acc-proto-select">
                <option value="web" ${(!acc || acc.protocol_kind === 'web') ? 'selected' : ''}>web（真实闲鱼 Web 协议）</option>
                <option value="mock" ${acc && acc.protocol_kind === 'mock' ? 'selected' : ''}>mock（本地测试闭环）</option>
              </select>
            </div>
          </div>

          <div class="field">
            <label>独立代理 URL ${isEdit ? `（当前：${esc(acc.proxy_safe)}；留空不改，填 direct 切回直连）` : '（可选，留空为直连；扫码登录将自动沿用此代理出口）'}</label>
            <input name="proxy_url" id="acc-proxy-input" type="text" placeholder="direct 或 http://user:pass@ip:port 或 socks5://user:pass@ip:port" />
          </div>

          <!-- 登录方式切换：闲鱼扫码登录 / 手动粘贴 Cookie -->
          <div class="qr-panel">
            <div class="toolbar" style="margin-bottom:10px">
              <div class="tabs">
                <button type="button" class="tab-btn active" id="tab-login-qr">📱 闲鱼扫码登录</button>
                <button type="button" class="tab-btn" id="tab-login-cookie">📋 手动粘贴 Cookie</button>
              </div>
              <span class="pill ${caps.sidecar_enabled ? 'pill-success' : 'pill-warn'}">
                ${caps.sidecar_enabled ? '真实扫码 Sidecar 已就绪' : 'Sidecar 未开启（支持 Mock 演示）'}
              </span>
            </div>

            <!-- Tab 1: 闲鱼扫码登录 -->
            <div id="pane-login-qr">
              <div class="toolbar-group" style="gap:8px;flex-wrap:wrap">
                <button type="button" class="btn btn-primary btn-sm" id="btn-start-real-qr">获取闲鱼登录二维码</button>
                <button type="button" class="btn btn-secondary btn-sm" id="btn-start-mock-qr">⚡ Mock 模拟扫码演示</button>
                <span class="muted" style="font-size:12px">扫码成功后自动提取 Cookie、用户 ID（unb）与闲鱼昵称</span>
              </div>

              ${!caps.sidecar_enabled ? `
                <div class="qr-setup-hint" id="qr-sidecar-guide">
                  <strong>启用真实闲鱼扫码说明：</strong>Rust 主程序已预留 Sidecar 协议，启动项目自带的轻量 Python 扫码服务后即可直接扫码获取真实 Cookie 与昵称：
                  <pre>pip install -r sidecar/requirements.txt &amp;&amp; playwright install chromium
SIDECAR_TOKEN=dev python sidecar/qr_sidecar.py
# 然后在 .env 中设置 XIANYU_SIDECAR__ENABLED=true 与 SIDECAR_TOKEN=dev 并重启服务</pre>
                </div>
              ` : ''}

              <div class="qr-stage hidden" id="qr-stage">
                <img class="qr-img hidden" id="qr-img" alt="闲鱼登录二维码" />
                <div id="qr-status-line" style="font-weight:600;font-size:13px">正在获取二维码...</div>
                <div class="muted" id="qr-countdown" style="font-size:12px"></div>
                <div class="toolbar-group hidden" id="qr-mock-actions" style="margin-top:4px">
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-mock-qr-scan">1. 模拟手机已扫码</button>
                  <button type="button" class="btn btn-success btn-sm" id="btn-mock-qr-confirm">2. 模拟手机确认登录</button>
                </div>
              </div>

              <div class="qr-result-card hidden" id="qr-result-card">
                <div style="display:flex;justify-content:space-between;align-items:center">
                  <strong class="text-success">✓ 扫码登录成功！已安全提取账号所需信息</strong>
                  <button type="button" class="btn btn-ghost btn-sm" id="btn-qr-reset">重新扫码</button>
                </div>
                <div class="qr-kv-grid" id="qr-kv-grid"></div>
                <div class="qr-keys-wrap" id="qr-keys-wrap"></div>
                <div class="muted" style="font-size:11.5px;margin-top:6px">
                  原始 Cookie 明文已暂存于服务端内存一次性票据（10 分钟有效），提交表单时直接 AES-256-GCM 加密入库，全程不暴露于浏览器。
                </div>
              </div>
            </div>

            <!-- Tab 2: 手动粘贴 Cookie -->
            <div id="pane-login-cookie" class="hidden">
              <div class="field" style="margin-bottom:0">
                <label>登录 Cookie ${isEdit ? '（留空表示不修改现有加密 Cookie）' : ''}</label>
                <textarea name="cookie" placeholder="粘贴浏览器抓包 Cookie，如 cookie2=...; unb=2200...; _m_h5_tk=..."></textarea>
              </div>
            </div>
          </div>

          <div class="field-row">
            <div class="field">
              <label>自动回复延时区间（ms）</label>
              <div class="field-row">
                <input name="reply_delay_min_ms" type="number" min="0" value="${acc ? acc.reply_delay_min_ms : 2000}" />
                <input name="reply_delay_max_ms" type="number" min="0" value="${acc ? acc.reply_delay_max_ms : 6000}" />
              </div>
            </div>
            <div class="field">
              <label>自动发货延时区间（ms）</label>
              <div class="field-row">
                <input name="delivery_delay_min_ms" type="number" min="0" value="${acc ? acc.delivery_delay_min_ms : 1000}" />
                <input name="delivery_delay_max_ms" type="number" min="0" value="${acc ? acc.delivery_delay_max_ms : 3000}" />
              </div>
            </div>
          </div>
          <div class="field-row">
            <div class="field">
              <label>令牌桶限流（条/分钟）</label>
              <input name="rate_limit_per_min" type="number" min="1" max="600" value="${acc ? acc.rate_limit_per_min : 20}" />
            </div>
            <div class="field">
              <label>人工接管冷却时间（分钟）</label>
              <input name="manual_takeover_minutes" type="number" min="1" value="${acc ? acc.manual_takeover_minutes : 30}" />
            </div>
          </div>
          <div class="checkbox-row">
            <label class="checkbox-label"><input type="checkbox" name="auto_delivery_enabled" ${!acc || acc.auto_delivery_enabled ? 'checked' : ''} /> 开启自动发货</label>
            <label class="checkbox-label"><input type="checkbox" name="auto_reply_enabled" ${!acc || acc.auto_reply_enabled ? 'checked' : ''} /> 开启自动回复</label>
            <label class="checkbox-label"><input type="checkbox" name="ai_enabled" ${acc && acc.ai_enabled ? 'checked' : ''} /> 开启 AI 智能客服</label>
            ${!isEdit ? `<label class="checkbox-label"><input type="checkbox" name="auto_start" checked /> 创建后立即启动</label>` : ''}
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">取消</button>
        <button class="btn btn-primary" id="btn-save-account">${isEdit ? '保存并热重载' : '创建账号'}</button>
      `,
      onMount: () => {
        const switchLoginTab = (tab) => {
          $('#tab-login-qr').classList.toggle('active', tab === 'qr');
          $('#tab-login-cookie').classList.toggle('active', tab === 'cookie');
          $('#pane-login-qr').classList.toggle('hidden', tab !== 'qr');
          $('#pane-login-cookie').classList.toggle('hidden', tab !== 'cookie');
        };
        $('#tab-login-qr').addEventListener('click', () => switchLoginTab('qr'));
        $('#tab-login-cookie').addEventListener('click', () => switchLoginTab('cookie'));

        const startQrFlow = async (mode) => {
          stopQrPolling();
          qrTicket = null;
          qrNick = null;
          qrUid = null;
          $('#qr-result-card').classList.add('hidden');
          $('#qr-stage').classList.remove('hidden');
          $('#qr-img').classList.add('hidden');
          $('#qr-mock-actions').classList.add('hidden');
          $('#qr-status-line').textContent = '正在请求生成登录二维码...';
          $('#qr-countdown').textContent = '';

          const proxyUrl = String($('#acc-proxy-input').value || '').trim();
          try {
            const res = await api('/api/v1/qr/start', {
              method: 'POST',
              body: {
                mode,
                account_id: acc ? acc.id : null,
                proxy_url: proxyUrl || null,
              },
            });
            activeSessionToken = res.session_token;
            activeQrMode = res.mode;
            activeExpiresAt = res.expires_at_ms || (Date.now() + 180_000);

            if (res.qr_image_data_uri) {
              $('#qr-img').src = res.qr_image_data_uri;
              $('#qr-img').classList.remove('hidden');
            }
            if (res.mode === 'mock') {
              $('#qr-mock-actions').classList.remove('hidden');
              $('#qr-status-line').textContent = 'Mock 演示二维码已就绪，请点击下方按钮模拟扫码';
              if (!isEdit) $('#acc-proto-select').value = 'mock';
            } else {
              $('#qr-status-line').textContent = '请打开手机「闲鱼 App」扫描上方二维码并确认登录';
            }

            const tickPoll = async () => {
              const remainSec = Math.max(0, Math.ceil((activeExpiresAt - Date.now()) / 1000));
              const cdEl = $('#qr-countdown');
              if (cdEl) cdEl.textContent = remainSec > 0 ? `二维码有效期剩余 ${remainSec} 秒` : '二维码已过期';

              try {
                const st = await api(`/api/v1/qr/${encodeURIComponent(activeSessionToken)}`);
                if (st.status === 'pending') {
                  if (activeQrMode !== 'mock') {
                    $('#qr-status-line').textContent = '等待闲鱼 App 扫描二维码...';
                  }
                } else if (st.status === 'scanned') {
                  $('#qr-status-line').textContent = '📱 已扫码！请在手机闲鱼 App 中点击「确认登录」';
                } else if (st.status === 'expired') {
                  stopQrPolling();
                  $('#qr-status-line').textContent = '⚠ 二维码已过期，请点击上方按钮重新获取';
                  $('#qr-mock-actions').classList.add('hidden');
                } else if (st.status === 'confirmed') {
                  stopQrPolling();
                  qrTicket = st.login_ticket;
                  qrNick = st.nick || null;
                  qrUid = st.xianyu_user_id || null;

                  // 自动填充空白的账号备注名
                  const nameInput = $('#acc-name-input');
                  if (nameInput && !nameInput.value.trim()) {
                    nameInput.value = qrNick || (qrUid ? `闲鱼_${qrUid}` : '闲鱼新账号');
                  }

                  $('#qr-stage').classList.add('hidden');
                  const kv = $('#qr-kv-grid');
                  kv.innerHTML = `
                    <div><span class="muted">平台用户 ID（unb）：</span><strong class="mono">${esc(qrUid || '未识别')}</strong></div>
                    <div><span class="muted">闲鱼昵称：</span><strong>${esc(qrNick || '未识别')}</strong></div>
                    <div><span class="muted">捕获 Cookie 项数：</span><strong>${st.cookie_count || 0} 项</strong></div>
                    <div><span class="muted">核心凭据校验：</span>${st.has_core_cookies ? '<span class="text-success">✓ 完整（含 unb / cookie2）</span>' : '<span class="text-warn">缺少部分核心字段</span>'}</div>
                  `;
                  $('#qr-keys-wrap').innerHTML = (st.cookie_keys || [])
                    .map((k) => `<span class="pill pill-info mono">${esc(k)}</span>`)
                    .join('');
                  $('#qr-result-card').classList.remove('hidden');
                  toast('闲鱼扫码成功！已自动提取账号信息，点击底部按钮保存即可。', 'success');
                }
              } catch (err) {
                stopQrPolling();
                $('#qr-status-line').textContent = `轮询中断：${err.message}`;
              }
            };

            state.qrPollTimer = setInterval(tickPoll, 1400);
            tickPoll();
          } catch (e) {
            $('#qr-status-line').textContent = `获取二维码失败：${e.message}`;
            toast(e.message, 'warn');
          }
        };

        $('#btn-start-real-qr').addEventListener('click', () => startQrFlow('sidecar'));
        $('#btn-start-mock-qr').addEventListener('click', () => startQrFlow('mock'));
        $('#btn-qr-reset').addEventListener('click', () => {
          qrTicket = null;
          qrNick = null;
          qrUid = null;
          $('#qr-result-card').classList.add('hidden');
          $('#qr-stage').classList.add('hidden');
        });

        $('#btn-mock-qr-scan').addEventListener('click', async () => {
          if (!activeSessionToken) return;
          try {
            await api(`/api/v1/mock/qr/${encodeURIComponent(activeSessionToken)}/action`, {
              method: 'POST',
              body: { action: 'scan' },
            });
          } catch (e) { toast(e.message, 'danger'); }
        });
        $('#btn-mock-qr-confirm').addEventListener('click', async () => {
          if (!activeSessionToken) return;
          try {
            await api(`/api/v1/mock/qr/${encodeURIComponent(activeSessionToken)}/action`, {
              method: 'POST',
              body: { action: 'confirm' },
            });
          } catch (e) { toast(e.message, 'danger'); }
        });

        $('#btn-save-account').addEventListener('click', async () => {
          const f = $('#acc-form');
          const fd = new FormData(f);
          const name = String(fd.get('name') || '').trim();
          if (!name) return toast('请填写账号备注名（或先扫码自动回填）', 'warn');

          const payload = {
            name,
            protocol_kind: fd.get('protocol_kind'),
            reply_delay_min_ms: Number(fd.get('reply_delay_min_ms') || 0),
            reply_delay_max_ms: Number(fd.get('reply_delay_max_ms') || 0),
            delivery_delay_min_ms: Number(fd.get('delivery_delay_min_ms') || 0),
            delivery_delay_max_ms: Number(fd.get('delivery_delay_max_ms') || 0),
            rate_limit_per_min: Number(fd.get('rate_limit_per_min') || 20),
            manual_takeover_minutes: Number(fd.get('manual_takeover_minutes') || 30),
            auto_delivery_enabled: f.elements.auto_delivery_enabled.checked,
            auto_reply_enabled: f.elements.auto_reply_enabled.checked,
            ai_enabled: f.elements.ai_enabled.checked,
          };
          const cookie = String(fd.get('cookie') || '').trim();
          const proxy = String(fd.get('proxy_url') || '').trim();
          if (qrTicket) {
            payload.qr_login_ticket = qrTicket;
            if (qrNick) payload.nick = qrNick;
            if (qrUid) payload.xianyu_user_id = qrUid;
          } else if (cookie) {
            payload.cookie = cookie;
          }
          if (proxy) payload.proxy_url = proxy;
          if (!isEdit) payload.auto_start = f.elements.auto_start.checked;

          try {
            if (isEdit) {
              await api(`/api/v1/accounts/${acc.id}`, { method: 'PATCH', body: payload });
              toast('账号配置已更新并热重载', 'success');
            } else {
              await api('/api/v1/accounts', { method: 'POST', body: payload });
              toast('账号创建成功', 'success');
            }
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`保存失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  async function openAccountAlertsModal(accountId) {
    try {
      const logs = await api(`/api/v1/alerts?account_id=${accountId}&limit=50`);
      const body = logs.length
        ? logs.map((al) => `
            <div class="alert-item">
              <div>
                <div class="alert-title">
                  <span class="pill ${al.level === 'critical' ? 'pill-danger' : al.level === 'warning' ? 'pill-warn' : 'pill-info'}">${esc(al.category)}</span>
                  <strong style="margin-left:6px">${esc(al.title)}</strong>
                </div>
                <div class="alert-content">${esc(al.content)}</div>
                <div class="muted" style="font-size:11px;margin-top:4px">${fmtTime(al.created_at)} · 状态：${al.acknowledged ? '已确认' : '未确认'}</div>
              </div>
              ${al.acknowledged ? '' : `<button class="btn btn-secondary btn-sm" data-alert-ack="${al.id}">确认</button>`}
            </div>`).join('')
        : `<div class="empty-box">该账号暂无风控或异常告警记录 ✓</div>`;

      showModal({
        title: `风控与告警日志 · ${accountName(accountId)}`,
        size: 'modal-lg',
        bodyHtml: body,
        footerHtml: `<button class="btn btn-secondary" onclick="document.getElementById('modal-close').click()">关闭</button>`,
        onMount: () => bindAlertAckButtons(() => openAccountAlertsModal(accountId)),
      });
    } catch (e) { toast(`查询风控日志失败：${e.message}`, 'danger'); }
  }

  async function openAccountItemsModal(accountId) {
    try {
      const items = await api(`/api/v1/accounts/${accountId}/items`);
      const listHtml = items.length
        ? items.map((it) => `
            <tr>
              <td class="mono">${esc(it.item_id)}</td>
              <td><strong>${esc(it.title)}</strong></td>
              <td>${it.require_confirmation ? `<span class="pill pill-warn">需确认 (${esc(it.confirmation_keywords.join('/'))})</span>` : '<span class="pill pill-muted">直接发卡</span>'}</td>
              <td>${it.ai_enabled === null ? '继承账号' : (it.ai_enabled ? '<span class="text-success">开启</span>' : '<span class="muted">关闭</span>')}</td>
            </tr>`).join('')
        : `<tr><td colspan="4" class="empty-box">暂未配置商品档案（未配置的商品默认按账号策略直接自动发货）</td></tr>`;

      showModal({
        title: `商品档案与防刷确认配置 · ${accountName(accountId)}`,
        size: 'modal-lg',
        bodyHtml: `
          <div class="table-wrap" style="margin-bottom:16px;border:1px solid var(--border);border-radius:8px">
            <table>
              <thead><tr><th>商品 ID</th><th>商品标题</th><th>确认防刷</th><th>商品 AI 开关</th></tr></thead>
              <tbody>${listHtml}</tbody>
            </table>
          </div>
          <form id="item-form">
            <div class="field-row">
              <div class="field"><label>商品 ID *</label><input name="item_id" type="text" required placeholder="如 item-demo" /></div>
              <div class="field"><label>商品标题 *</label><input name="title" type="text" required placeholder="如 VIP 月卡直充" /></div>
            </div>
            <div class="field">
              <label>商品专属知识（注入 AI 客服 System Prompt）</label>
              <textarea name="knowledge" placeholder="填写兑换网址、使用说明、售后规则等"></textarea>
            </div>
            <div class="field-row">
              <div class="field">
                <label>AI 客服覆盖开关</label>
                <select name="ai_enabled">
                  <option value="inherit">继承账号设置</option>
                  <option value="true">强制开启 AI</option>
                  <option value="false">强制关闭 AI</option>
                </select>
              </div>
              <div class="field">
                <label>发货确认关键词（逗号分隔）</label>
                <input name="confirmation_keywords" type="text" placeholder="确认收货,已确认" />
              </div>
            </div>
            <div class="field">
              <label>发货确认提示语（开启防刷后买家付款自动发送）</label>
              <input name="confirmation_prompt" type="text" placeholder="虚拟商品不退换，请回复【确认收货】提取卡密" />
            </div>
            <div class="checkbox-row">
              <label class="checkbox-label"><input type="checkbox" name="require_confirmation" /> 开启发货确认语句防刷</label>
              <label class="checkbox-label"><input type="checkbox" name="auto_delivery_enabled" checked /> 允许自动发货</label>
              <label class="checkbox-label"><input type="checkbox" name="auto_reply_enabled" checked /> 允许自动回复</label>
            </div>
          </form>
        `,
        footerHtml: `
          <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">关闭</button>
          <button class="btn btn-primary" id="btn-save-item">保存商品配置</button>
        `,
        onMount: () => {
          $('#btn-save-item').addEventListener('click', async () => {
            const f = $('#item-form');
            const fd = new FormData(f);
            const itemId = String(fd.get('item_id') || '').trim();
            if (!itemId) return toast('请填写商品 ID', 'warn');
            const aiSel = fd.get('ai_enabled');
            const kws = String(fd.get('confirmation_keywords') || '')
              .split(/[,，]/).map((s) => s.trim()).filter(Boolean);
            try {
              await api(`/api/v1/accounts/${accountId}/items/${encodeURIComponent(itemId)}`, {
                method: 'PUT',
                body: {
                  title: String(fd.get('title') || itemId).trim(),
                  knowledge: String(fd.get('knowledge') || '').trim() || null,
                  ai_enabled: aiSel === 'inherit' ? null : aiSel === 'true',
                  auto_delivery_enabled: f.elements.auto_delivery_enabled.checked,
                  auto_reply_enabled: f.elements.auto_reply_enabled.checked,
                  require_confirmation: f.elements.require_confirmation.checked,
                  confirmation_prompt: String(fd.get('confirmation_prompt') || '').trim() || null,
                  confirmation_keywords: kws,
                },
              });
              toast(`商品 ${itemId} 配置已保存`, 'success');
              openAccountItemsModal(accountId);
            } catch (e) { toast(`保存失败：${e.message}`, 'danger'); }
          });
        },
      });
    } catch (e) { toast(`加载商品失败：${e.message}`, 'danger'); }
  }

  // ==========================================================================
  // VIEW 3: 卡密仓库
  // ==========================================================================
  function renderCards() {
    const groupCards = state.cardGroups.length
      ? state.cardGroups.map((g) => {
          const s = g.stock;
          const isLow = s.available <= g.low_stock_threshold;
          return `
            <div class="card">
              <div class="card-header">
                <div>
                  <h3 class="card-title">${esc(g.name)} <span class="muted mono">#${g.id}</span></h3>
                  ${g.description ? `<div class="muted" style="font-size:12px">${esc(g.description)}</div>` : ''}
                </div>
                ${isLow ? '<span class="pill pill-danger">库存不足预警</span>' : '<span class="pill pill-success">库存正常</span>'}
              </div>
              <div class="card-body">
                <div class="field-row-3 num" style="text-align:center;margin-bottom:12px">
                  <div style="padding:8px;background:var(--surface-alt);border-radius:6px">
                    <div class="muted" style="font-size:11.5px">可用库存</div>
                    <strong style="font-size:20px" class="${isLow ? 'text-danger' : 'text-success'}">${s.available}</strong>
                  </div>
                  <div style="padding:8px;background:var(--surface-alt);border-radius:6px">
                    <div class="muted" style="font-size:11.5px">已发出</div>
                    <strong style="font-size:20px">${s.delivered}</strong>
                  </div>
                  <div style="padding:8px;background:var(--surface-alt);border-radius:6px">
                    <div class="muted" style="font-size:11.5px">锁定 / 作废</div>
                    <strong style="font-size:16px">${s.allocated} / ${s.voided}</strong>
                  </div>
                </div>
                <div class="muted" style="font-size:12px;margin-bottom:12px">低库存预警阈值：${g.low_stock_threshold} 张</div>
                <div class="actions-cell">
                  <button class="btn btn-primary btn-sm" data-import-group="${g.id}">批量导入卡密</button>
                  <button class="btn btn-secondary btn-sm" data-view-keys="${g.id}">卡密明细 / 已发记录</button>
                  <button class="btn btn-ghost btn-sm text-danger" data-del-group="${g.id}">删除</button>
                </div>
              </div>
            </div>`;
        }).join('')
      : `<div class="card"><div class="empty-box">暂无卡密分组，点击右上角「+ 新建卡密分组」创建库存池。</div></div>`;

    const bindingRows = state.bindings.length
      ? state.bindings.map((b) => `
          <tr>
            <td>${esc(accountName(b.account_id))}</td>
            <td class="mono">${esc(b.item_id)}</td>
            <td>${b.sku_key ? `<span class="pill pill-info">${esc(b.sku_key)}</span>` : '<span class="muted">全部规格兜底</span>'}</td>
            <td><span class="pill pill-muted">${esc(sourceLabel(b.source_type))}</span></td>
            <td>
              ${b.source_type === 'card_pool' ? `${esc(groupName(b.card_group_id))} × ${b.keys_per_unit}/件` : ''}
              ${b.source_type === 'fixed' ? (b.has_fixed_content ? '已加密存储固定内容' : '未填内容') : ''}
              ${b.source_type === 'external_api' ? `<span class="mono">${esc(b.external_api_url || '-')}</span>` : ''}
            </td>
            <td class="muted" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(b.message_template)}</td>
            <td><button class="btn btn-ghost btn-sm text-danger" data-del-binding="${b.id}">解绑</button></td>
          </tr>`).join('')
      : `<tr><td colspan="7" class="empty-box">暂无商品 SKU 发货绑定，请点击「+ 绑定商品与 SKU」。</td></tr>`;

    $('#content').innerHTML = `
      <div class="toolbar">
        <div class="toolbar-group muted">支持三种发货源：卡密池（一单一码/多码）、固定内容复用、外部 API 动态取卡</div>
        <div class="toolbar-group">
          <button class="btn btn-secondary" id="btn-new-binding">+ 绑定商品与 SKU</button>
          <button class="btn btn-primary" id="btn-new-group">+ 新建卡密分组</button>
        </div>
      </div>

      <div class="grid-3">${groupCards}</div>

      <section class="card">
        <div class="card-header">
          <h2 class="card-title">商品 + SKU 发货源绑定关系（${state.bindings.length}）</h2>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>账号</th><th>商品 ID</th><th>SKU 规格</th><th>发货源</th><th>目标池 / 地址</th><th>发货消息模板</th><th>操作</th></tr>
            </thead>
            <tbody>${bindingRows}</tbody>
          </table>
        </div>
      </section>
    `;

    $('#btn-new-group').addEventListener('click', openCreateGroupModal);
    $('#btn-new-binding').addEventListener('click', openUpsertBindingModal);
    $$('[data-import-group]').forEach((b) => b.addEventListener('click', () => openImportCardsModal(Number(b.dataset.importGroup))));
    $$('[data-view-keys]').forEach((b) => b.addEventListener('click', () => openCardKeysModal(Number(b.dataset.viewKeys))));
    $$('[data-del-group]').forEach((b) => b.addEventListener('click', async () => {
      const id = Number(b.dataset.delGroup);
      if (!confirm(`确定删除卡密分组 #${id}？`)) return;
      try {
        await api(`/api/v1/card-groups/${id}`, { method: 'DELETE' });
        toast('分组已删除', 'success');
        refreshCurrentView();
      } catch (e) { toast(`删除失败：${e.message}`, 'danger'); }
    }));
    $$('[data-del-binding]').forEach((b) => b.addEventListener('click', async () => {
      const id = Number(b.dataset.delBinding);
      if (!confirm(`确定解除发货绑定 #${id}？`)) return;
      try {
        await api(`/api/v1/bindings/${id}`, { method: 'DELETE' });
        toast('已解除绑定', 'success');
        refreshCurrentView();
      } catch (e) { toast(`操作失败：${e.message}`, 'danger'); }
    }));
  }

  function openCreateGroupModal() {
    const accOpts = state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)} (#${a.id})</option>`).join('');
    showModal({
      title: '新建卡密分组（可选同步绑定商品 SKU）',
      bodyHtml: `
        <form id="group-form">
          <div class="field-row">
            <div class="field"><label>分组名称 *</label><input name="name" type="text" required placeholder="如：网易云黑胶月卡" /></div>
            <div class="field"><label>低库存告警阈值</label><input name="low_stock_threshold" type="number" min="0" value="5" /></div>
          </div>
          <div class="field"><label>备注说明</label><input name="description" type="text" placeholder="可选描述" /></div>
          <hr style="border:none;border-top:1px solid var(--border);margin:14px 0" />
          <p class="help-text">可选：创建后立即将该分组绑定到指定商品与 SKU（留空商品 ID 则仅创建分组）。</p>
          <div class="field-row-3">
            <div class="field">
              <label>绑定账号</label>
              <select name="account_id">${accOpts || '<option value="">请先创建账号</option>'}</select>
            </div>
            <div class="field"><label>商品 ID</label><input name="item_id" type="text" placeholder="如 item-demo" /></div>
            <div class="field"><label>SKU 规格（空=兜底）</label><input name="sku_key" type="text" placeholder="如 30天会员" /></div>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">取消</button>
        <button class="btn btn-primary" id="btn-save-group">创建</button>
      `,
      onMount: () => {
        $('#btn-save-group').addEventListener('click', async () => {
          const fd = new FormData($('#group-form'));
          try {
            const grp = await api('/api/v1/card-groups', {
              method: 'POST',
              body: {
                name: String(fd.get('name') || '').trim(),
                description: String(fd.get('description') || '').trim() || null,
                low_stock_threshold: Number(fd.get('low_stock_threshold') || 5),
              },
            });
            const itemId = String(fd.get('item_id') || '').trim();
            const accId = Number(fd.get('account_id') || 0);
            if (itemId && accId) {
              await api('/api/v1/bindings', {
                method: 'PUT',
                body: {
                  account_id: accId,
                  item_id: itemId,
                  sku_key: String(fd.get('sku_key') || '').trim(),
                  source_type: 'card_pool',
                  card_group_id: grp.id,
                  keys_per_unit: 1,
                  message_template: '感谢购买{item_title}，您的卡密如下：\n{card_keys}',
                },
              });
            }
            toast(`卡密分组「${grp.name}」创建成功`, 'success');
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`创建失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  function openImportCardsModal(groupId) {
    showModal({
      title: `批量导入卡密 · ${groupName(groupId)}`,
      bodyHtml: `
        <form id="import-form">
          <p class="help-text">每行一条卡密，系统将自动去除首尾空白/空行，通过 HMAC 盲索引自动去重，并以 AES-256-GCM 静态加密入库。</p>
          <div class="field">
            <label>导入批次号（可选）</label>
            <input name="import_batch" type="text" placeholder="如 batch-20261228" />
          </div>
          <div class="field">
            <label>卡密列表（一行一条）*</label>
            <textarea name="text" rows="9" class="mono" placeholder="VIP-KEY-0001&#10;VIP-KEY-0002&#10;VIP-KEY-0003"></textarea>
          </div>
          <div id="import-result" class="hidden" style="padding:10px;border-radius:6px;background:var(--success-soft);color:var(--success);font-size:13px"></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">关闭</button>
        <button class="btn btn-primary" id="btn-do-import">加密并导入</button>
      `,
      onMount: () => {
        $('#btn-do-import').addEventListener('click', async () => {
          const fd = new FormData($('#import-form'));
          const text = String(fd.get('text') || '');
          if (!text.trim()) return toast('请粘贴至少一条卡密', 'warn');
          try {
            const res = await api(`/api/v1/card-groups/${groupId}/import`, {
              method: 'POST',
              body: {
                text,
                import_batch: String(fd.get('import_batch') || '').trim() || null,
              },
            });
            const box = $('#import-result');
            box.textContent = `导入完成：共 ${res.total_lines} 行 · 新增 ${res.imported} 条 · 重复跳过 ${res.duplicates} 条 · 空行 ${res.empty_skipped} 行`;
            box.classList.remove('hidden');
            toast(`成功导入 ${res.imported} 条卡密`, 'success');
            refreshCurrentView(true);
          } catch (e) { toast(`导入失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  async function openCardKeysModal(groupId, statusFilter = '') {
    try {
      const qs = new URLSearchParams({ limit: '100' });
      if (statusFilter) qs.set('status', statusFilter);
      const keys = await api(`/api/v1/card-groups/${groupId}/keys?${qs.toString()}`);
      const rows = keys.length
        ? keys.map((k) => `
            <tr>
              <td class="mono">#${k.id}</td>
              <td class="mono">${esc(k.secret_masked)}</td>
              <td>${statusPill(k.status)}</td>
              <td class="mono">${esc(k.bound_order_id || '-')}</td>
              <td class="muted">${esc(k.import_batch || '-')}</td>
              <td class="muted">${fmtTime(k.delivered_at || k.allocated_at || k.created_at)}</td>
              <td>${(k.status === 'available' || k.status === 'allocated') ? `<button class="btn btn-ghost btn-sm text-danger" data-void-key="${k.id}">作废</button>` : '-'}</td>
            </tr>`).join('')
        : `<tr><td colspan="7" class="empty-box">该筛选条件下暂无卡密记录</td></tr>`;

      showModal({
        title: `卡密明细与已发记录 · ${groupName(groupId)}`,
        size: 'modal-lg',
        bodyHtml: `
          <div class="toolbar" style="margin-bottom:12px">
            <div class="tabs">
              ${[['', '全部'], ['available', '可用'], ['allocated', '已锁定'], ['delivered', '已发出'], ['voided', '已作废']]
                .map(([v, lbl]) => `<button class="tab-btn ${statusFilter === v ? 'active' : ''}" data-key-tab="${v}">${lbl}</button>`).join('')}
            </div>
            <span class="muted" style="font-size:12px">为防后台泄密，卡密默认仅展示前后 2 位打码预览</span>
          </div>
          <div class="table-wrap" style="border:1px solid var(--border);border-radius:8px">
            <table>
              <thead><tr><th>ID</th><th>卡密（打码）</th><th>状态</th><th>绑定订单</th><th>批次</th><th>更新时间</th><th>操作</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        `,
        footerHtml: `<button class="btn btn-secondary" onclick="document.getElementById('modal-close').click()">关闭</button>`,
        onMount: () => {
          $$('[data-key-tab]').forEach((b) => b.addEventListener('click', () => openCardKeysModal(groupId, b.dataset.keyTab)));
          $$('[data-void-key]').forEach((b) => b.addEventListener('click', async () => {
            const id = Number(b.dataset.voidKey);
            if (!confirm(`确定作废卡密 #${id}？作废后不可恢复。`)) return;
            try {
              await api(`/api/v1/card-keys/${id}/void`, { method: 'POST' });
              toast('卡密已作废', 'success');
              openCardKeysModal(groupId, statusFilter);
              refreshCurrentView(true);
            } catch (e) { toast(`作废失败：${e.message}`, 'danger'); }
          }));
        },
      });
    } catch (e) { toast(`查询卡密失败：${e.message}`, 'danger'); }
  }

  function openUpsertBindingModal() {
    const accOpts = state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)} (#${a.id})</option>`).join('');
    const grpOpts = state.cardGroups.map((g) => `<option value="${g.id}">${esc(g.name)} (剩余 ${g.stock.available})</option>`).join('');
    showModal({
      title: '新增 / 更新商品 + SKU 发货源绑定',
      bodyHtml: `
        <form id="binding-form">
          <div class="field-row">
            <div class="field"><label>所属账号 *</label><select name="account_id" required>${accOpts}</select></div>
            <div class="field">
              <label>发货源类型 *</label>
              <select name="source_type" id="bind-source-type">
                <option value="card_pool">卡密池（一单一码/多码）</option>
                <option value="fixed">固定内容复用（网盘/教程）</option>
                <option value="external_api">外部 Webhook/API 动态取卡</option>
              </select>
            </div>
          </div>
          <div class="field-row">
            <div class="field"><label>商品 ID *</label><input name="item_id" type="text" required placeholder="如 item-demo" /></div>
            <div class="field"><label>SKU 规格（留空作为该商品兜底）</label><input name="sku_key" type="text" placeholder="如 颜色:黑色;版本:月卡" /></div>
          </div>
          <div id="src-card-pool" class="field-row">
            <div class="field"><label>卡密分组 *</label><select name="card_group_id">${grpOpts}</select></div>
            <div class="field"><label>每件扣减卡密条数</label><input name="keys_per_unit" type="number" min="1" value="1" /></div>
          </div>
          <div id="src-fixed" class="field hidden">
            <label>固定发货内容（AES-256-GCM 加密存储）*</label>
            <textarea name="fixed_content" placeholder="如：网盘链接 https://pan.example.com/s/xxx 提取码：8888"></textarea>
          </div>
          <div id="src-external" class="hidden">
            <div class="field-row">
              <div class="field"><label>外部取卡 API URL *</label><input name="external_api_url" type="text" placeholder="https://erp.example.com/api/fetch-card" /></div>
              <div class="field"><label>HMAC-SHA256 签名密钥</label><input name="external_api_secret" type="password" placeholder="可选，配置后开启双向签名校验" /></div>
            </div>
            <div class="field"><label>超时时间（ms）</label><input name="external_timeout_ms" type="number" min="500" value="8000" /></div>
          </div>
          <div class="field">
            <label>发货消息模板（支持 {card_keys} {buyer_nick} {item_title} {sku_name} {order_id} {quantity}）</label>
            <textarea name="message_template">感谢购买{item_title}，您的卡密如下：&#10;{card_keys}</textarea>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">取消</button>
        <button class="btn btn-primary" id="btn-save-binding">保存绑定</button>
      `,
      onMount: () => {
        const sel = $('#bind-source-type');
        const toggleSrc = () => {
          $('#src-card-pool').classList.toggle('hidden', sel.value !== 'card_pool');
          $('#src-fixed').classList.toggle('hidden', sel.value !== 'fixed');
          $('#src-external').classList.toggle('hidden', sel.value !== 'external_api');
        };
        sel.addEventListener('change', toggleSrc);
        toggleSrc();

        $('#btn-save-binding').addEventListener('click', async () => {
          const fd = new FormData($('#binding-form'));
          const st = fd.get('source_type');
          try {
            await api('/api/v1/bindings', {
              method: 'PUT',
              body: {
                account_id: Number(fd.get('account_id')),
                item_id: String(fd.get('item_id') || '').trim(),
                sku_key: String(fd.get('sku_key') || '').trim(),
                source_type: st,
                card_group_id: st === 'card_pool' ? Number(fd.get('card_group_id')) : null,
                keys_per_unit: Number(fd.get('keys_per_unit') || 1),
                fixed_content: st === 'fixed' ? String(fd.get('fixed_content') || '') : null,
                external_api_url: st === 'external_api' ? String(fd.get('external_api_url') || '').trim() : null,
                external_api_secret: st === 'external_api' ? (String(fd.get('external_api_secret') || '').trim() || null) : null,
                external_timeout_ms: st === 'external_api' ? Number(fd.get('external_timeout_ms') || 8000) : null,
                message_template: String(fd.get('message_template') || '{card_keys}'),
                enabled: true,
              },
            });
            toast('商品发货绑定已保存', 'success');
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`保存失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  // ==========================================================================
  // VIEW 4: 自动回复规则 & AI 控制
  // ==========================================================================
  function renderRules() {
    const aiBar = state.accounts.length
      ? state.accounts.map((a) => `
          <div style="padding:10px 14px;border:1px solid var(--border);border-radius:8px;background:var(--surface-alt);display:flex;align-items:center;gap:10px">
            <div>
              <strong style="font-size:13px">${esc(a.name)}</strong>
              <div class="muted" style="font-size:11px">冷却 ${a.manual_takeover_minutes} 分钟</div>
            </div>
            <button class="toggle-chip ${a.auto_reply_enabled ? 'on' : ''}" data-ai-toggle="auto_reply_enabled" data-id="${a.id}" data-val="${a.auto_reply_enabled}">自动回复 ${a.auto_reply_enabled ? '开' : '关'}</button>
            <button class="toggle-chip ${a.ai_enabled ? 'on' : ''}" data-ai-toggle="ai_enabled" data-id="${a.id}" data-val="${a.ai_enabled}">AI客服 ${a.ai_enabled ? '开' : '关'}</button>
          </div>`).join('')
      : `<div class="muted">暂无账号</div>`;

    let tabBody = '';
    if (state.rulesTab === 'rules') {
      const rows = state.rules.length
        ? state.rules.map((r) => `
            <tr>
              <td><span class="pill ${r.layer === 'item_exclusive' ? 'pill-info' : 'pill-muted'}">${r.layer === 'item_exclusive' ? '商品专属' : '关键词/正则'}</span></td>
              <td class="muted">${r.account_id ? esc(accountName(r.account_id)) : '全局账号'}${r.item_id ? ` / <span class="mono">${esc(r.item_id)}</span>` : ''}</td>
              <td><span class="pill pill-muted">${esc(r.match_type)}</span> <code style="margin-left:4px">${esc(r.pattern)}</code></td>
              <td style="max-width:260px">${esc(r.reply_content)}</td>
              <td class="num">${r.priority}</td>
              <td class="num">${r.hit_count}</td>
              <td><button class="toggle-chip ${r.enabled ? 'on' : ''}" data-rule-toggle="${r.id}" data-val="${r.enabled}">${r.enabled ? '启用' : '停用'}</button></td>
              <td class="actions-cell">
                <button class="btn btn-secondary btn-sm" data-rule-edit="${r.id}">编辑</button>
                <button class="btn btn-ghost btn-sm text-danger" data-rule-del="${r.id}">删除</button>
              </td>
            </tr>`).join('')
        : `<tr><td colspan="8" class="empty-box">暂无自动回复规则，点击「+ 新增规则」添加。</td></tr>`;
      tabBody = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>责任链层级</th><th>作用域</th><th>匹配模式</th><th>回复内容</th><th>优先级</th><th>命中数</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } else if (state.rulesTab === 'knowledge') {
      const rows = state.knowledge.length
        ? state.knowledge.map((k) => `
            <tr>
              <td><strong>${esc(k.title)}</strong></td>
              <td class="muted">${k.account_id ? esc(accountName(k.account_id)) : '全局'}${k.item_id ? ` / <span class="mono">${esc(k.item_id)}</span>` : ''}</td>
              <td class="mono">${esc(k.keywords || '-')}</td>
              <td style="max-width:340px">${esc(k.content)}</td>
              <td><button class="btn btn-ghost btn-sm text-danger" data-kn-del="${k.id}">删除</button></td>
            </tr>`).join('')
        : `<tr><td colspan="5" class="empty-box">暂无 RAG 知识片段，点击「+ 新增知识片段」增强 AI 回答准确度。</td></tr>`;
      tabBody = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>标题</th><th>作用域</th><th>召回关键词</th><th>知识内容</th><th>操作</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } else {
      const now = Date.now();
      const rows = state.conversations.length
        ? state.conversations.map((c) => {
            const inCooldown = c.manual_takeover_until && c.manual_takeover_until > now;
            return `
              <tr>
                <td>${esc(accountName(c.account_id))}</td>
                <td class="mono">${esc(c.session_id)}</td>
                <td>${esc(c.buyer_nick || c.buyer_id || '-')}</td>
                <td class="num">${c.ai_rounds} 轮</td>
                <td>
                  ${c.auto_reply_disabled ? '<span class="pill pill-danger">已关闭托管</span>' : (inCooldown ? `<span class="pill pill-warn">人工冷却至 ${fmtTime(c.manual_takeover_until)}</span>` : '<span class="pill pill-success">自动托管中</span>')}
                </td>
                <td class="actions-cell">
                  <button class="btn btn-secondary btn-sm" data-conv-toggle="${c.account_id}|${esc(c.session_id)}" data-disabled="${!c.auto_reply_disabled}">${c.auto_reply_disabled ? '恢复托管' : '关闭托管'}</button>
                  <button class="btn btn-ghost btn-sm" data-conv-cool="${c.account_id}|${esc(c.session_id)}">冷却 30 分钟</button>
                </td>
              </tr>`;
          }).join('')
        : `<tr><td colspan="6" class="empty-box">暂无活跃会话记录</td></tr>`;
      tabBody = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>账号</th><th>会话 ID</th><th>买家</th><th>AI 轮次</th><th>托管状态</th><th>操作</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    }

    $('#content').innerHTML = `
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">各账号自动回复 &amp; AI 智能客服总开关</h2>
          <span class="muted" style="font-size:12px">责任链优先级：人工接管冷却 → 发货确认词 → 商品专属规则 → 关键词/正则 → AI+RAG → 默认兜底</span>
        </div>
        <div class="card-body" style="display:flex;gap:10px;flex-wrap:wrap">${aiBar}</div>
      </section>

      <div class="toolbar">
        <div class="tabs">
          <button class="tab-btn ${state.rulesTab === 'rules' ? 'active' : ''}" data-rtab="rules">回复规则 (${state.rules.length})</button>
          <button class="tab-btn ${state.rulesTab === 'knowledge' ? 'active' : ''}" data-rtab="knowledge">RAG 知识片段 (${state.knowledge.length})</button>
          <button class="tab-btn ${state.rulesTab === 'conversations' ? 'active' : ''}" data-rtab="conversations">会话与人工冷却 (${state.conversations.length})</button>
        </div>
        <div class="toolbar-group">
          ${state.rulesTab === 'knowledge'
            ? `<button class="btn btn-primary" id="btn-new-knowledge">+ 新增知识片段</button>`
            : `<button class="btn btn-primary" id="btn-new-rule">+ 新增回复规则</button>`}
        </div>
      </div>

      <section class="card">${tabBody}</section>
    `;

    $$('[data-rtab]').forEach((b) => b.addEventListener('click', () => {
      state.rulesTab = b.dataset.rtab;
      renderRules();
    }));
    $$('[data-ai-toggle]').forEach((b) => b.addEventListener('click', async () => {
      const id = Number(b.dataset.id);
      const field = b.dataset.aiToggle;
      const next = b.dataset.val !== 'true';
      try {
        await api(`/api/v1/accounts/${id}`, { method: 'PATCH', body: { [field]: next } });
        toast('账号开关已更新', 'success');
        refreshCurrentView();
      } catch (e) { toast(`更新失败：${e.message}`, 'danger'); }
    }));
    const btnRule = $('#btn-new-rule');
    if (btnRule) btnRule.addEventListener('click', () => openRuleModal(null));
    const btnKn = $('#btn-new-knowledge');
    if (btnKn) btnKn.addEventListener('click', openKnowledgeModal);

    $$('[data-rule-edit]').forEach((b) => b.addEventListener('click', () => {
      const r = state.rules.find((x) => x.id === Number(b.dataset.ruleEdit));
      if (r) openRuleModal(r);
    }));
    $$('[data-rule-toggle]').forEach((b) => b.addEventListener('click', async () => {
      const id = Number(b.dataset.ruleToggle);
      const next = b.dataset.val !== 'true';
      try {
        await api(`/api/v1/rules/${id}`, { method: 'PATCH', body: { enabled: next } });
        refreshCurrentView();
      } catch (e) { toast(`更新失败：${e.message}`, 'danger'); }
    }));
    $$('[data-rule-del]').forEach((b) => b.addEventListener('click', async () => {
      if (!confirm('确定删除该回复规则？')) return;
      try {
        await api(`/api/v1/rules/${b.dataset.ruleDel}`, { method: 'DELETE' });
        toast('规则已删除', 'success');
        refreshCurrentView();
      } catch (e) { toast(`删除失败：${e.message}`, 'danger'); }
    }));
    $$('[data-kn-del]').forEach((b) => b.addEventListener('click', async () => {
      if (!confirm('确定删除该知识片段？')) return;
      try {
        await api(`/api/v1/knowledge/${b.dataset.knDel}`, { method: 'DELETE' });
        toast('知识片段已删除', 'success');
        refreshCurrentView();
      } catch (e) { toast(`删除失败：${e.message}`, 'danger'); }
    }));
    $$('[data-conv-toggle]').forEach((b) => b.addEventListener('click', async () => {
      const [aid, sid] = b.dataset.convToggle.split('|');
      try {
        await api(`/api/v1/conversations/${aid}/${encodeURIComponent(sid)}/auto-reply`, {
          method: 'POST',
          body: { auto_reply_disabled: b.dataset.disabled === 'true' },
        });
        toast('会话托管状态已更新', 'success');
        refreshCurrentView();
      } catch (e) { toast(`更新失败：${e.message}`, 'danger'); }
    }));
    $$('[data-conv-cool]').forEach((b) => b.addEventListener('click', async () => {
      const [aid, sid] = b.dataset.convCool.split('|');
      try {
        await api(`/api/v1/conversations/${aid}/${encodeURIComponent(sid)}/auto-reply`, {
          method: 'POST',
          body: { manual_takeover_minutes: 30 },
        });
        toast('已激活 30 分钟人工接管冷却', 'success');
        refreshCurrentView();
      } catch (e) { toast(`设置失败：${e.message}`, 'danger'); }
    }));
  }

  function openRuleModal(rule) {
    const isEdit = !!rule;
    const accOpts = `<option value="">全部账号（全局）</option>` +
      state.accounts.map((a) => `<option value="${a.id}" ${rule && rule.account_id === a.id ? 'selected' : ''}>${esc(a.name)} (#${a.id})</option>`).join('');
    showModal({
      title: isEdit ? `编辑回复规则 #${rule.id}` : '新增自动回复规则',
      bodyHtml: `
        <form id="rule-form">
          ${!isEdit ? `
            <div class="field-row-3">
              <div class="field">
                <label>规则层级 *</label>
                <select name="layer">
                  <option value="keyword">关键词 / 正则规则</option>
                  <option value="item_exclusive">指定商品专属规则（更高优先）</option>
                </select>
              </div>
              <div class="field"><label>所属账号</label><select name="account_id">${accOpts}</select></div>
              <div class="field"><label>商品 ID（专属规则必填）</label><input name="item_id" type="text" placeholder="留空为全局" /></div>
            </div>` : ''}
          <div class="field-row-3">
            <div class="field">
              <label>匹配方式 *</label>
              <select name="match_type">
                <option value="contains" ${!rule || rule.match_type === 'contains' ? 'selected' : ''}>contains（包含）</option>
                <option value="exact" ${rule && rule.match_type === 'exact' ? 'selected' : ''}>exact（精确）</option>
                <option value="regex" ${rule && rule.match_type === 'regex' ? 'selected' : ''}>regex（正则）</option>
              </select>
            </div>
            <div class="field"><label>匹配关键词 / 正则 *</label><input name="pattern" type="text" required value="${esc(rule ? rule.pattern : '')}" placeholder="如：秒发 或 ^怎么(用|激活)" /></div>
            <div class="field"><label>优先级（越小越先）</label><input name="priority" type="number" value="${rule ? rule.priority : 100}" /></div>
          </div>
          <div class="field">
            <label>自动回复内容 *（支持动态变量：{buyer_nick} {item_title} {sku_name} {order_status}）</label>
            <textarea name="reply_content" required placeholder="您好{buyer_nick}，拍下后 24 小时自动秒发哦~">${esc(rule ? rule.reply_content : '')}</textarea>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">取消</button>
        <button class="btn btn-primary" id="btn-save-rule">保存规则</button>
      `,
      onMount: () => {
        $('#btn-save-rule').addEventListener('click', async () => {
          const fd = new FormData($('#rule-form'));
          try {
            if (isEdit) {
              await api(`/api/v1/rules/${rule.id}`, {
                method: 'PATCH',
                body: {
                  match_type: fd.get('match_type'),
                  pattern: String(fd.get('pattern') || '').trim(),
                  reply_content: String(fd.get('reply_content') || '').trim(),
                  priority: Number(fd.get('priority') || 100),
                },
              });
              toast('规则已更新', 'success');
            } else {
              const accVal = String(fd.get('account_id') || '');
              const itemVal = String(fd.get('item_id') || '').trim();
              await api('/api/v1/rules', {
                method: 'POST',
                body: {
                  account_id: accVal ? Number(accVal) : null,
                  item_id: itemVal || null,
                  layer: fd.get('layer'),
                  match_type: fd.get('match_type'),
                  pattern: String(fd.get('pattern') || '').trim(),
                  reply_content: String(fd.get('reply_content') || '').trim(),
                  priority: Number(fd.get('priority') || 100),
                  enabled: true,
                },
              });
              toast('规则创建成功', 'success');
            }
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`保存失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  function openKnowledgeModal() {
    const accOpts = `<option value="">全部账号</option>` +
      state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)} (#${a.id})</option>`).join('');
    showModal({
      title: '新增轻量 RAG 知识片段',
      bodyHtml: `
        <form id="kn-form">
          <div class="field-row">
            <div class="field"><label>所属账号</label><select name="account_id">${accOpts}</select></div>
            <div class="field"><label>商品 ID（留空为全局知识）</label><input name="item_id" type="text" placeholder="如 item-demo" /></div>
          </div>
          <div class="field-row">
            <div class="field"><label>标题 *</label><input name="title" type="text" required placeholder="如：卡密有效期与激活方式" /></div>
            <div class="field"><label>召回关键词（逗号分隔）</label><input name="keywords" type="text" placeholder="有效期,激活,过期,多久" /></div>
          </div>
          <div class="field"><label>知识正文 *</label><textarea name="content" required placeholder="输入供 AI 参考的准确说明"></textarea></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" onclick="document.getElementById('modal-close').click()">取消</button>
        <button class="btn btn-primary" id="btn-save-kn">保存知识</button>
      `,
      onMount: () => {
        $('#btn-save-kn').addEventListener('click', async () => {
          const fd = new FormData($('#kn-form'));
          const accVal = String(fd.get('account_id') || '');
          try {
            await api('/api/v1/knowledge', {
              method: 'POST',
              body: {
                account_id: accVal ? Number(accVal) : null,
                item_id: String(fd.get('item_id') || '').trim() || null,
                title: String(fd.get('title') || '').trim(),
                keywords: String(fd.get('keywords') || '').trim(),
                content: String(fd.get('content') || '').trim(),
                enabled: true,
              },
            });
            toast('知识片段已保存', 'success');
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`保存失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  // ==========================================================================
  // VIEW 5: 订单与发货记录
  // ==========================================================================
  function renderOrders() {
    const accOpts = `<option value="">全部账号</option>` +
      state.accounts.map((a) => `<option value="${a.id}" ${String(a.id) === String(state.orderAccountId) ? 'selected' : ''}>${esc(a.name)}</option>`).join('');

    const retryableStatuses = new Set(['manual_intervention_required', 'delivery_failed', 'retry_pending', 'paid', 'key_allocated', 'message_sent']);
    const rows = state.orders.length
      ? state.orders.map((o) => `
          <tr>
            <td class="mono"><strong>${esc(o.order_id)}</strong></td>
            <td>${esc(accountName(o.account_id))}</td>
            <td>
              <div class="mono" style="font-size:12px">${esc(o.item_id || '-')}</div>
              ${o.sku_name ? `<div class="muted" style="font-size:11.5px">SKU: ${esc(o.sku_name)}</div>` : ''}
            </td>
            <td class="num">${o.quantity} 件 / ${o.key_count} 码</td>
            <td>${esc(sourceLabel(o.source_type))}</td>
            <td>${statusPill(o.status)}</td>
            <td class="num">${o.retry_count}/${o.max_retries}</td>
            <td class="muted" style="max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(o.last_error || '')}">${esc(o.last_error || '-')}</td>
            <td class="muted">${fmtTime(o.updated_at)}</td>
            <td class="actions-cell">
              <button class="btn btn-secondary btn-sm" data-order-detail="${esc(o.order_id)}">审计</button>
              ${retryableStatuses.has(o.status) ? `<button class="btn btn-primary btn-sm" data-order-retry="${esc(o.order_id)}">手动补发</button>` : ''}
            </td>
          </tr>`).join('')
      : `<tr><td colspan="10" class="empty-box">暂无符合条件的发货订单记录</td></tr>`;

    $('#content').innerHTML = `
      <div class="toolbar">
        <div class="toolbar-group">
          <div class="tabs">
            ${[['all', '全部订单'], ['attention', '异常待处理'], ['manual_intervention_required', '需人工介入'], ['awaiting_confirmation', '待买家确认'], ['completed', '已完成']]
              .map(([v, lbl]) => `<button class="tab-btn ${state.orderFilter === v ? 'active' : ''}" data-ofilter="${v}">${lbl}</button>`).join('')}
          </div>
          <select id="order-acc-filter" style="width:auto">${accOpts}</select>
        </div>
        <div class="toolbar-group">
          <button class="btn btn-secondary" id="btn-run-reconcile">↻ 手动执行补偿扫描</button>
        </div>
      </div>

      <section class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>订单号</th><th>账号</th><th>商品 / SKU</th><th>数量</th><th>发货源</th><th>状态</th><th>重试</th><th>最近错误</th><th>更新时间</th><th>操作</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
    `;

    $$('[data-ofilter]').forEach((b) => b.addEventListener('click', () => {
      state.orderFilter = b.dataset.ofilter;
      refreshCurrentView();
    }));
    $('#order-acc-filter').addEventListener('change', (e) => {
      state.orderAccountId = e.target.value;
      refreshCurrentView();
    });
    $('#btn-run-reconcile').addEventListener('click', triggerReconcile);
    bindOrderRetryButtons();
    $$('[data-order-detail]').forEach((b) => b.addEventListener('click', () => openOrderDetailModal(b.dataset.orderDetail)));
  }

  async function openOrderDetailModal(orderId) {
    try {
      const data = await api(`/api/v1/orders/${encodeURIComponent(orderId)}`);
      const r = data.record;
      const attempts = data.attempts || [];
      const rows = attempts.length
        ? attempts.map((a) => `
            <tr>
              <td class="num">#${a.attempt_no}</td>
              <td class="mono">${esc(a.action)}</td>
              <td>${a.success ? '<span class="pill pill-success">成功</span>' : '<span class="pill pill-danger">失败</span>'}</td>
              <td class="muted">${esc(a.error || '-')}</td>
              <td class="muted">${fmtTime(a.created_at)}</td>
            </tr>`).join('')
        : `<tr><td colspan="5" class="empty-box">暂无执行尝试记录</td></tr>`;

      showModal({
        title: `订单发货审计 · ${r.order_id}`,
        size: 'modal-lg',
        bodyHtml: `
          <div class="field-row-3" style="margin-bottom:14px">
            <div><span class="muted">当前状态：</span>${statusPill(r.status)}</div>
            <div><span class="muted">买家：</span>${esc(r.buyer_nick || r.buyer_id || '-')}</div>
            <div><span class="muted">会话 ID：</span><span class="mono">${esc(r.session_id || '-')}</span></div>
            <div><span class="muted">已绑定卡密数：</span><strong>${r.key_count}</strong></div>
            <div><span class="muted">锁卡时间：</span>${fmtTime(r.keys_allocated_at)}</div>
            <div><span class="muted">发送时间：</span>${fmtTime(r.message_sent_at)}</div>
          </div>
          ${r.last_error ? `<div class="auth-error" style="margin-bottom:12px">最近错误：${esc(r.last_error)}</div>` : ''}
          <h4 style="margin:0 0 8px">发货动作审计日志（delivery_attempts）</h4>
          <div class="table-wrap" style="border:1px solid var(--border);border-radius:8px">
            <table>
              <thead><tr><th>次序</th><th>动作</th><th>结果</th><th>错误信息</th><th>时间</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        `,
        footerHtml: `<button class="btn btn-secondary" onclick="document.getElementById('modal-close').click()">关闭</button>`,
      });
    } catch (e) { toast(`获取订单详情失败：${e.message}`, 'danger'); }
  }

  // ==========================================================================
  // VIEW 6: Mock 调试台
  // ==========================================================================
  function renderMockConsole() {
    const mocks = state.accounts.filter((a) => a.protocol_kind === 'mock');
    const mockOpts = mocks.map((a) => `<option value="${a.id}" ${a.id === state.selectedMockAccountId ? 'selected' : ''}>${esc(a.name)} (#${a.id}) [${a.status}]</option>`).join('');
    const currentMock = mocks.find((a) => a.id === state.selectedMockAccountId);

    const outbox = state.mockOutbox;
    const outboxHtml = outbox && outbox.messages && outbox.messages.length
      ? outbox.messages.slice().reverse().map((m) => `
          <div class="outbox-entry">
            <div class="outbox-meta">
              <span>会话 <code class="mono">${esc(m.session_id)}</code> → 买家 <code class="mono">${esc(m.buyer_id)}</code></span>
              <span>${fmtTime(m.at_ms)}</span>
            </div>
            <div class="outbox-text">${esc(m.content)}</div>
          </div>`).join('')
      : `<div class="empty-box">暂未收到模拟出站消息。向左侧表单发送测试消息或付款事件后将实时显示在这里。</div>`;

    const shipmentsHtml = outbox && outbox.shipments && outbox.shipments.length
      ? outbox.shipments.map((oid) => `<span class="pill pill-success mono">${esc(oid)}</span>`).join(' ')
      : `<span class="muted">暂无</span>`;

    $('#content').innerHTML = `
      <div class="toolbar">
        <div class="toolbar-group">
          <label style="font-weight:600">当前调试 Mock 账号：</label>
          <select id="mock-acc-select" style="width:auto;min-width:220px">
            ${mockOpts || '<option value="">暂无 Mock 账号</option>'}
          </select>
          ${currentMock ? statusPill(currentMock.status) : ''}
          ${currentMock && currentMock.status !== 'online' ? `<button class="btn btn-primary btn-sm" data-acc-start="${currentMock.id}">恢复上线</button>` : ''}
        </div>
        <div class="toolbar-group">
          <button class="btn btn-primary" id="btn-bootstrap-demo">⚡ 一键初始化测试闭环环境</button>
        </div>
      </div>

      ${!currentMock ? `
        <section class="card">
          <div class="card-body empty-box">
            尚未创建 <code>protocol_kind = mock</code> 的测试账号。<br/>
            点击右上角 <strong>「⚡ 一键初始化测试闭环环境」</strong>，系统将自动创建 1 个零延时 Mock 账号、导入 10 张测试卡密、绑定商品 <code>item-demo</code> 并创建关键词规则，立即体验完整闭环！
          </div>
        </section>
      ` : `
        <div class="grid-2">
          <div style="display:flex;flex-direction:column;gap:16px">
            <!-- 1. 模拟聊天 -->
            <section class="card">
              <div class="card-header"><h2 class="card-title">1. 模拟买家 / 商家聊天消息</h2></div>
              <div class="card-body">
                <form id="mock-chat-form">
                  <div class="field-row-3">
                    <div class="field"><label>会话 ID</label><input name="session_id" type="text" value="s-demo-1" required /></div>
                    <div class="field"><label>买家 ID</label><input name="buyer_id" type="text" value="buyer-demo-1" required /></div>
                    <div class="field"><label>商品 ID（可选）</label><input name="item_id" type="text" value="item-demo" /></div>
                  </div>
                  <div class="field"><label>消息内容</label><input name="text" type="text" value="请问拍下秒发吗？" required /></div>
                  <div class="toolbar">
                    <label class="checkbox-label"><input type="checkbox" name="is_self" /> 模拟商家人工回复（触发 30 分钟冷却拦截）</label>
                    <button type="submit" class="btn btn-primary btn-sm">发送模拟消息</button>
                  </div>
                </form>
              </div>
            </section>

            <!-- 2. 模拟付款 & 并发重复推送 -->
            <section class="card">
              <div class="card-header">
                <h2 class="card-title">2. 模拟买家付款 &amp; 并发防重发测试</h2>
                <button class="btn btn-secondary btn-sm" id="btn-inject-send-fault" title="让下 1 次发卡消息报错，测试失败重试与手动补发">注入 1 次发送故障</button>
              </div>
              <div class="card-body">
                <form id="mock-pay-form">
                  <div class="field-row">
                    <div class="field"><label>订单号（点击生成唯一单号）</label><input name="order_id" id="mock-order-id" type="text" value="ORD-DEMO-${Date.now().toString().slice(-5)}" required /></div>
                    <div class="field"><label>商品 ID</label><input name="item_id" type="text" value="item-demo" required /></div>
                  </div>
                  <div class="field-row-3">
                    <div class="field"><label>买家 ID</label><input name="buyer_id" type="text" value="buyer-demo-1" required /></div>
                    <div class="field"><label>购买数量</label><input name="quantity" type="number" min="1" value="1" /></div>
                    <div class="field"><label>重复推送次数（并发防重压测）</label><input name="pushes" type="number" min="1" max="50" value="10" /></div>
                  </div>
                  <div class="toolbar">
                    <span class="muted" style="font-size:12px">设 pushes=10~20 可立即验证零重复扣卡、零重复发消息</span>
                    <button type="submit" class="btn btn-success btn-sm">触发模拟付款</button>
                  </div>
                </form>
              </div>
            </section>

            <!-- 3. 模拟风控与退款 -->
            <section class="card">
              <div class="card-header"><h2 class="card-title">3. 模拟风控熔断与退款事件</h2></div>
              <div class="card-body">
                <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
                  <button class="btn btn-danger btn-sm" data-mock-risk="slider_captcha">触发滑块验证（RiskPaused）</button>
                  <button class="btn btn-danger btn-sm" data-mock-risk="face_verification">触发人脸核验</button>
                  <button class="btn btn-warn btn-sm" data-mock-risk="cookie_expired">触发 Cookie 失效</button>
                </div>
                <form id="mock-refund-form" style="display:flex;gap:8px;align-items:center">
                  <input name="order_id" type="text" placeholder="输入订单号模拟买家退款" style="flex:1" />
                  <button type="submit" class="btn btn-secondary btn-sm">模拟退款</button>
                </form>
              </div>
            </section>
          </div>

          <!-- 右侧实时出站监视器 -->
          <section class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">模拟出站箱（实时每 2.5s 自动刷新）</h2>
                <div class="muted" style="font-size:12px">WS 状态：${outbox && outbox.connected ? '<span class="text-success">已连接</span>' : '<span class="text-danger">已断开</span>'} · 建连次数：${outbox ? outbox.connect_count : 0}</div>
              </div>
              <button class="btn btn-secondary btn-sm" id="btn-refresh-outbox">↻ 立即刷新</button>
            </div>
            <div class="card-body">
              <div style="margin-bottom:12px">
                <div class="muted" style="font-size:12px;margin-bottom:6px">平台已确认无需物流发货的订单（${outbox ? outbox.shipments.length : 0}）：</div>
                <div style="display:flex;gap:6px;flex-wrap:wrap">${shipmentsHtml}</div>
              </div>
              <div class="muted" style="font-size:12px;margin-bottom:6px">机器人 / 发货引擎发出的全部消息（${outbox ? outbox.messages.length : 0}）：</div>
              <div class="outbox-list" id="mock-outbox-list">${outboxHtml}</div>
            </div>
          </section>
        </div>
      `}
    `;

    $('#btn-bootstrap-demo').addEventListener('click', bootstrapDemoSandbox);
    bindAccountQuickActions();

    const sel = $('#mock-acc-select');
    if (sel) {
      sel.addEventListener('change', (e) => {
        state.selectedMockAccountId = e.target.value ? Number(e.target.value) : null;
        refreshCurrentView();
      });
    }

    if (!currentMock) return;
    const aid = currentMock.id;

    $('#btn-refresh-outbox').addEventListener('click', () => refreshMockOutbox(false));

    $('#mock-chat-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const f = e.target;
      const fd = new FormData(f);
      try {
        const res = await api(`/api/v1/mock/accounts/${aid}/chat`, {
          method: 'POST',
          body: {
            session_id: String(fd.get('session_id') || '').trim(),
            buyer_id: String(fd.get('buyer_id') || '').trim(),
            item_id: String(fd.get('item_id') || '').trim() || null,
            text: String(fd.get('text') || ''),
            is_self: f.elements.is_self.checked,
          },
        });
        toast(res.injected ? '模拟消息已注入 WS 流' : '账号当前离线，消息未送达', res.injected ? 'success' : 'warn');
        setTimeout(() => refreshMockOutbox(true), 300);
      } catch (err) { toast(`发送失败：${err.message}`, 'danger'); }
    });

    $('#mock-pay-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const oid = String(fd.get('order_id') || '').trim();
      const pushes = Number(fd.get('pushes') || 1);
      try {
        const res = await api(`/api/v1/mock/accounts/${aid}/payment`, {
          method: 'POST',
          body: {
            order_id: oid,
            buyer_id: String(fd.get('buyer_id') || '').trim(),
            item_id: String(fd.get('item_id') || '').trim(),
            quantity: Number(fd.get('quantity') || 1),
            pushes,
          },
        });
        toast(`订单 ${oid} 已并发推送 ${res.pushed_events} 次付款事件`, 'success');
        $('#mock-order-id').value = `ORD-DEMO-${Date.now().toString().slice(-5)}`;
        setTimeout(() => refreshMockOutbox(true), 350);
      } catch (err) { toast(`付款模拟失败：${err.message}`, 'danger'); }
    });

    $('#btn-inject-send-fault').addEventListener('click', async () => {
      try {
        await api(`/api/v1/mock/accounts/${aid}/fault`, {
          method: 'POST',
          body: { op: 'send_text', times: 1, message: '模拟网络超时（用于验证不二次扣卡与手动补发）' },
        });
        toast('已注入 1 次发消息故障：下一次发货将失败并进入重试/异常单列表', 'warn');
      } catch (err) { toast(`注入失败：${err.message}`, 'danger'); }
    });

    $$('[data-mock-risk]').forEach((b) => b.addEventListener('click', async () => {
      const kind = b.dataset.mockRisk;
      try {
        await api(`/api/v1/mock/accounts/${aid}/risk`, {
          method: 'POST',
          body: { kind, detail: `Mock 调试台主动触发 ${kind}` },
        });
        toast(`已注入风控事件 [${kind}]，账号将立即熔断至 RiskPaused`, 'danger');
        setTimeout(() => refreshCurrentView(true), 300);
      } catch (err) { toast(`注入失败：${err.message}`, 'danger'); }
    }));

    $('#mock-refund-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const oid = String(new FormData(e.target).get('order_id') || '').trim();
      if (!oid) return toast('请输入需要退款的订单号', 'warn');
      try {
        await api(`/api/v1/mock/accounts/${aid}/refund`, {
          method: 'POST',
          body: { order_id: oid, reason: 'Mock 调试台模拟买家退款' },
        });
        toast(`已推送订单 ${oid} 退款事件`, 'info');
      } catch (err) { toast(`模拟退款失败：${err.message}`, 'danger'); }
    });
  }

  async function refreshMockOutbox(silent = true) {
    if (!state.selectedMockAccountId) return;
    try {
      state.mockOutbox = await api(`/api/v1/mock/accounts/${state.selectedMockAccountId}/outbox`);
      if (state.view === 'mock') renderMockConsole();
    } catch (e) {
      if (!silent) toast(`刷新出站箱失败：${e.message}`, 'danger');
    }
  }

  async function bootstrapDemoSandbox() {
    const suffix = Date.now().toString().slice(-4);
    try {
      const acc = await api('/api/v1/accounts', {
        method: 'POST',
        body: {
          name: `Mock测试店-${suffix}`,
          protocol_kind: 'mock',
          cookie: `cookie2=demo_${suffix}; unb=9900${suffix}`,
          reply_delay_min_ms: 0,
          reply_delay_max_ms: 0,
          delivery_delay_min_ms: 0,
          delivery_delay_max_ms: 0,
          rate_limit_per_min: 120,
          auto_start: true,
        },
      });
      const grp = await api('/api/v1/card-groups', {
        method: 'POST',
        body: { name: `测试卡密池-${suffix}`, low_stock_threshold: 3 },
      });
      const lines = Array.from({ length: 10 }, (_, i) => `DEMO-CARD-${suffix}-${String(i + 1).padStart(3, '0')}`);
      await api(`/api/v1/card-groups/${grp.id}/import`, {
        method: 'POST',
        body: { lines, import_batch: `demo-${suffix}` },
      });
      await api(`/api/v1/accounts/${acc.id}/items/item-demo`, {
        method: 'PUT',
        body: { title: '演示 VIP 月卡（自动秒发）', knowledge: '兑换官网 https://demo.example.com' },
      });
      await api('/api/v1/bindings', {
        method: 'PUT',
        body: {
          account_id: acc.id,
          item_id: 'item-demo',
          sku_key: '',
          source_type: 'card_pool',
          card_group_id: grp.id,
          keys_per_unit: 1,
          message_template: '亲爱的{buyer_nick}，您的{item_title}卡密：\n{card_keys}\n感谢惠顾！',
        },
      });
      await api('/api/v1/rules', {
        method: 'POST',
        body: {
          account_id: acc.id,
          layer: 'keyword',
          match_type: 'contains',
          pattern: '秒发',
          reply_content: '您好{buyer_nick}，拍下 24 小时全自动秒发卡密哦~',
          priority: 10,
        },
      });
      state.selectedMockAccountId = acc.id;
      toast('测试闭环环境初始化完成（1 账号 + 10 张卡密 + 商品绑定 + 关键词规则）！', 'success');
      setTimeout(() => refreshCurrentView(), 250);
    } catch (e) { toast(`初始化失败：${e.message}`, 'danger'); }
  }

  // --------------------------------------------------------------------------
  // Shared Action Bindings
  // --------------------------------------------------------------------------
  function bindAccountQuickActions() {
    $$('[data-acc-start]').forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/accounts/${b.dataset.accStart}/start`, { method: 'POST' });
        toast('已发送启动指令', 'success');
        setTimeout(() => refreshCurrentView(true), 250);
      } catch (e) { toast(`启动失败：${e.message}`, 'danger'); }
    }));
    $$('[data-acc-pause]').forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/accounts/${b.dataset.accPause}/pause`, {
          method: 'POST',
          body: { reason: '管理员后台手动暂停' },
        });
        toast('账号已暂停', 'info');
        setTimeout(() => refreshCurrentView(true), 250);
      } catch (e) { toast(`暂停失败：${e.message}`, 'danger'); }
    }));
  }

  function bindOrderRetryButtons() {
    $$('[data-order-retry]').forEach((b) => b.addEventListener('click', async () => {
      const oid = b.dataset.orderRetry;
      b.disabled = true;
      try {
        const res = await api(`/api/v1/orders/${encodeURIComponent(oid)}/retry`, {
          method: 'POST',
          body: { reset_retry_count: true },
        });
        toast(`订单 ${oid} 手动补发结果：${res.result}`, res.result === 'completed' ? 'success' : 'warn');
        refreshCurrentView();
      } catch (e) {
        toast(`手动补发失败：${e.message}`, 'danger');
        b.disabled = false;
      }
    }));
  }

  function bindAlertAckButtons(onDone = null) {
    $$('[data-alert-ack]').forEach((b) => b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/alerts/${b.dataset.alertAck}/ack`, { method: 'POST' });
        toast('告警已确认', 'success');
        if (onDone) onDone();
        refreshCurrentView(true);
      } catch (e) { toast(`确认失败：${e.message}`, 'danger'); }
    }));
  }

  async function triggerReconcile() {
    try {
      const rep = await api('/api/v1/reconcile/run', { method: 'POST' });
      toast(`补偿完成：轮询 ${rep.polled_accounts} 账号 · 发现漏单 ${rep.discovered_pending_orders} · 重试 ${rep.retried_records} · 成功 ${rep.completed}`, 'success');
      refreshCurrentView();
    } catch (e) { toast(`补偿执行失败：${e.message}`, 'danger'); }
  }

  // --------------------------------------------------------------------------
  // Theme & Global Listeners & Boot
  // --------------------------------------------------------------------------
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }

  function init() {
    const savedTheme = localStorage.getItem(THEME_KEY) || 'light';
    applyTheme(savedTheme);

    $('#btn-theme').addEventListener('click', () => {
      applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
    });
    $('#btn-token').addEventListener('click', () => openAuthModal(''));
    $('#btn-refresh').addEventListener('click', () => refreshCurrentView());
    $('#btn-menu').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
    $('#modal-close').addEventListener('click', closeModal);
    $('#modal-backdrop').addEventListener('click', (e) => {
      if (e.target === $('#modal-backdrop')) closeModal();
    });

    $$('.nav-item').forEach((b) => b.addEventListener('click', () => setView(b.dataset.view)));

    $('#auth-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const val = $('#auth-token-input').value.trim();
      verifyAndEnter(val, false);
    });
    $('#auth-skip-btn').addEventListener('click', () => verifyAndEnter('', true));

    // 首次打开（localStorage 无记录）弹出 ADMIN_TOKEN 输入框；已有记录则直接连接
    if (state.token === null) {
      openAuthModal('');
    } else {
      connectWebSocket();
      refreshCurrentView();
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
