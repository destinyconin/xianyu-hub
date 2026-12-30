/* ============================================================================
 * xianyu-hub Production Visual Management Console
 * Session Cookie Auth · Invite-Only Registration · Admin User & Invite Manager
 * ============================================================================ */
(() => {
  'use strict';

  const THEME_KEY = 'xianyu_theme';

  const state = {
    user: null,
    sidecarEnabled: false,
    desktopMode: false,
    authServerHost: '',
    authModeInfo: null,
    desktopEnv: null,
    desktopInstallPoll: null,
    view: 'dashboard',
    ws: null,
    wsRetryTimer: null,
    wsBackoffMs: 4000,
    // Cached server data
    overview: null,
    accounts: [],
    items: [],
    cardGroups: [],
    bindings: [],
    rules: [],
    knowledge: [],
    conversations: [],
    orders: [],
    attentionOrders: [],
    postActions: [],
    alerts: [],
    adminUsers: [],
    adminInvites: [],
    // View sub-state
    rulesTab: 'rules',
    itemAccountId: '',
    itemSearch: '',
    orderFilter: 'all',
    orderAccountId: '',
    userSearch: '',
    inviteFilter: 'all',
    dashStockFilter: 'all',
    loadedViews: {},
    lastGlobalAt: 0,
    navSeq: 0,
    modalSeq: 0,
    qrPollTimer: null,
    qrPollSeq: 0,
  };

  const DEFAULT_AUTO_RATE_TEXT = '感谢您的认可与支持，交易非常愉快，欢迎下次再来~';
  const RATE_TEXT_PRESETS = [
    { label: '温馨感谢', text: '感谢您的认可与支持，交易非常愉快，欢迎下次再来~' },
    { label: '简洁好评', text: '非常爽快的买家，确认收货及时，合作愉快！' },
    { label: '引导复购', text: '感谢亲的好评与信任，祝您使用愉快，有任何问题随时联系，期待下次光临~' },
  ];

  // Apple SF-style monochrome inline SVG icons (zero emoji across the entire project)
  function svgIcon(name, size = 14) {
    const paths = {
      eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
      'eye-off': '<path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19"/><path d="M14.12 14.12a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
      trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 011-1h4a1 1 0 011 1v2"/>',
      copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>',
      refresh: '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 11-2.12-9.36L23 10"/>',
      check: '<polyline points="20 6 9 17 4 12"/>',
      plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
      'arrow-right': '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
      external: '<path d="M18 13v6a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
      download: '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
      folder: '<path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/>',
      power: '<path d="M18.36 6.64a9 9 0 11-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
    };
    const inner = paths[name] || '';
    return `<svg class="inline-icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
  }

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
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function fmtPriceCents(cents) {
    if (cents === null || cents === undefined || Number.isNaN(Number(cents))) return '-';
    return `¥${(Number(cents) / 100).toFixed(2)}`;
  }

  function safeImgUrl(url) {
    if (!url || typeof url !== 'string') return '';
    const trimmed = url.trim();
    if (trimmed.startsWith('https://')) return trimmed;
    if (trimmed.startsWith('//')) return `https:${trimmed}`;
    return '';
  }

  function itemStatusPill(status) {
    const map = {
      on_sale: ['在售', 'pill-success'],
      '在卖': ['在售', 'pill-success'],
      '出售中': ['在售', 'pill-success'],
      sold: ['已售出', 'pill-muted'],
      off_shelf: ['已下架', 'pill-warn'],
    };
    const [label, cls] = map[status] || [status || '在售', 'pill-info'];
    return `<span class="pill ${cls}">${esc(label)}</span>`;
  }

  function itemPriceRangeText(item) {
    const skus = Array.isArray(item.skus) ? item.skus : [];
    const prices = skus
      .map((s) => s.price_cents)
      .filter((p) => p !== null && p !== undefined && Number(p) > 0)
      .map(Number);
    if (prices.length) {
      const lo = Math.min(...prices);
      const hi = Math.max(...prices);
      return lo === hi ? fmtPriceCents(lo) : `${fmtPriceCents(lo)} ~ ${fmtPriceCents(hi)}`;
    }
    return fmtPriceCents(item.price_cents);
  }

  function findSkuBinding(accountId, itemId, sku) {
    const list = (state.bindings || []).filter(
      (b) => b.enabled && b.account_id === accountId && b.item_id === itemId
    );
    if (!sku) return list.find((b) => !b.sku_key) || null;
    const specVal = sku.spec_text && sku.spec_text.includes(':')
      ? sku.spec_text.split(':').slice(1).join(':').trim()
      : '';
    return (
      list.find((b) => b.sku_key === sku.sku_id) ||
      list.find((b) => b.sku_key === sku.spec_text) ||
      (specVal ? list.find((b) => b.sku_key === specVal) : null) ||
      null
    );
  }

  function formatBindingBrief(b) {
    if (!b) return '';
    if (b.source_type === 'card_pool') return `卡密池：${groupName(b.card_group_id)}`;
    if (b.source_type === 'fixed') return '固定内容';
    return '外部API';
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

  async function copyText(text, label = '已复制到剪贴板') {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      toast(label, 'success');
    } catch (_) {
      toast('复制失败，请手动选中复制', 'warn');
    }
  }

  function isAdmin() {
    return !!(state.user && state.user.role === 'admin');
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
      disabled: ['已禁用', 'pill-danger'],
      active: ['正常', 'pill-success'],
      exhausted: ['已用尽', 'pill-muted'],
      expired: ['已过期', 'pill-warn'],
      revoked: ['已作废', 'pill-danger'],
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
      // Post-action statuses
      pending: ['执行中', 'pill-info'],
      failed: ['失败', 'pill-danger'],
      skipped: ['已跳过', 'pill-muted'],
    };
    const [label, cls] = map[status] || [status || '-', 'pill-muted'];
    return `<span class="pill ${cls}">${esc(label)}</span>`;
  }

  function sourceLabel(src) {
    return ({ card_pool: '卡密池', fixed: '固定内容', external_api: '外部 API' })[src] || src || '-';
  }

  // --------------------------------------------------------------------------
  // HTTP API Client (HttpOnly Session Cookie)
  // --------------------------------------------------------------------------
  async function api(path, options = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(path, {
      method: options.method || 'GET',
      credentials: 'same-origin',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    if (res.status === 401 && !options.suppressAuthRedirect) {
      showAuthScreen('login');
      throw new Error('登录已过期，请重新登录');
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
  // Auth Screen (Login / Invite-Only Registration)
  // --------------------------------------------------------------------------
  function disconnectWebSocket() {
    clearTimeout(state.wsRetryTimer);
    if (state.ws) {
      try { state.ws.close(); } catch (_) {}
      state.ws = null;
    }
  }

  function showAuthScreen(tab = 'login', preserveInvite = false) {
    disconnectWebSocket();
    // 立即关闭并销毁弹窗内容（防止 401/登出后明文卡密弹窗滞留登录页顶层）
    closeModal();
    const mb = $('#modal-body');
    const mf = $('#modal-footer');
    if (mb) mb.innerHTML = '';
    if (mf) mf.innerHTML = '';
    const ct = $('#content');
    if (ct) ct.innerHTML = '';

    // 递增请求序号并彻底清空业务状态与筛选条件，防止跨账号切换数据泄露或 403 卡死
    state.navSeq += 1;
    state.modalSeq += 1;
    state.user = null;
    state.sidecarEnabled = false;
    state.view = 'dashboard';
    state.overview = null;
    state.accounts = [];
    state.items = [];
    state.cardGroups = [];
    state.bindings = [];
    state.rules = [];
    state.knowledge = [];
    state.conversations = [];
    state.orders = [];
    state.attentionOrders = [];
    state.postActions = [];
    state.alerts = [];
    state.adminUsers = [];
    state.adminInvites = [];
    state.rulesTab = 'rules';
    state.itemAccountId = '';
    state.itemSearch = '';
    state.orderFilter = 'all';
    state.orderAccountId = '';
    state.userSearch = '';
    state.inviteFilter = 'all';
    state.dashStockFilter = 'all';
    state.loadedViews = {};
    state.lastGlobalAt = 0;

    const savedInvite = preserveInvite ? ($('#reg-invite').value || '') : '';
    const lf = $('#login-form');
    const rf = $('#register-form');
    if (lf) lf.reset();
    if (rf) rf.reset();
    if (preserveInvite && savedInvite) $('#reg-invite').value = savedInvite;
    $('#app').classList.add('hidden');
    $('#auth-screen').classList.remove('hidden');
    switchAuthTab(tab);
  }

  function switchAuthTab(tab) {
    const isLogin = tab === 'login';
    $('#auth-tab-login').classList.toggle('active', isLogin);
    $('#auth-tab-register').classList.toggle('active', !isLogin);
    $('#login-form').classList.toggle('hidden', !isLogin);
    $('#register-form').classList.toggle('hidden', isLogin);
    $('#login-error').classList.add('hidden');
    $('#register-error').classList.add('hidden');
    if (!isLogin) {
      const ln = $('#login-notice');
      if (ln) ln.classList.add('hidden');
    }
  }

  function applyDesktopAuthBanner() {
    const banner = $('#auth-desktop-banner');
    const hostBadge = $('#auth-server-badge');
    if (!banner) return;
    if (state.desktopMode) {
      banner.classList.remove('hidden');
      if (hostBadge && state.authServerHost) {
        hostBadge.textContent = state.authServerHost;
      }
    } else {
      banner.classList.add('hidden');
    }
  }

  function updateDesktopEnvButton() {
    const btn = $('#btn-desktop-env');
    const dot = $('#desktop-env-dot');
    if (!btn) return;
    btn.classList.toggle('hidden', !state.desktopMode);
    if (!dot || !state.desktopEnv) return;
    if (!state.desktopEnv.all_required_ready) {
      dot.className = 'dot dot-danger';
    } else if (state.desktopEnv.qr_ready) {
      dot.className = 'dot dot-online';
    } else {
      dot.className = 'dot dot-warn';
    }
  }

  async function refreshDesktopEnvQuiet() {
    if (!state.desktopMode || !state.user) return null;
    try {
      const data = await api('/api/v1/desktop/env', { suppressAuthRedirect: true });
      if (data && data.env) {
        state.desktopEnv = data.env;
        state.sidecarEnabled = !!data.env.qr_ready;
        updateDesktopEnvButton();
        if (state.view === 'dashboard' && state.overview) {
          renderDashboard();
        }
        return data;
      }
    } catch (_) {}
    return null;
  }

  function enterConsole(user, sidecarEnabled = false, desktopMode = state.desktopMode) {
    state.user = user;
    state.sidecarEnabled = sidecarEnabled;
    state.desktopMode = !!desktopMode;
    $('#auth-screen').classList.add('hidden');
    $('#app').classList.remove('hidden');

    const disp = user.display_name || user.username;
    $('#user-display').textContent = disp;
    $('#user-username').textContent = `@${user.username}`;
    $('#user-avatar').textContent = disp.slice(0, 1).toUpperCase();
    const rolePill = $('#user-role-pill');
    rolePill.textContent = user.role === 'admin' ? '管理员' : (state.desktopMode ? '本地版用户' : '普通用户');
    rolePill.className = `pill ${user.role === 'admin' ? 'pill-info' : 'pill-muted'}`;

    $('#admin-nav-group').classList.toggle('hidden', state.desktopMode || !isAdmin());
    if ((state.desktopMode || !isAdmin()) && (state.view === 'users' || state.view === 'invites')) {
      state.view = 'dashboard';
    }

    updateDesktopEnvButton();

    // 仅在登录后拉取一次健康与版本信息，避免切换左侧菜单时阻塞网络
    api('/healthz', { suppressAuthRedirect: true })
      .then((health) => {
        if (health) $('#server-meta').textContent = `yu ·v${health.version}`;
      })
      .catch(() => {});

    if (state.desktopMode) {
      refreshDesktopEnvQuiet();
    }

    connectWebSocket();
    setView(state.view);
  }

  async function checkSessionAndBoot() {
    const params = new URLSearchParams(location.search);
    const inviteParam = (params.get('invite') || '').trim().toUpperCase();

    try {
      const mode = await api('/api/v1/auth/mode', { suppressAuthRedirect: true });
      if (mode) {
        state.authModeInfo = mode;
        state.desktopMode = !!mode.desktop_mode;
        state.authServerHost = mode.auth_server_host || '';
        applyDesktopAuthBanner();
      }
    } catch (_) {}

    try {
      const data = await api('/api/v1/auth/me', { suppressAuthRedirect: true });
      if (data && data.user) {
        if (data.auth_server_host) state.authServerHost = data.auth_server_host;
        enterConsole(data.user, !!data.sidecar_enabled, !!data.desktop_mode);
        return;
      }
    } catch (_) {}

    applyDesktopAuthBanner();
    if (inviteParam) {
      $('#reg-invite').value = inviteParam;
      showAuthScreen('register', true);
    } else if (state.authModeInfo && state.authModeInfo.default_auth_tab === 'register') {
      showAuthScreen('register');
    } else {
      showAuthScreen('login');
    }
  }

  // --------------------------------------------------------------------------
  // Real-time WebSocket (/ws/events, authenticated via HttpOnly Session Cookie)
  // --------------------------------------------------------------------------
  function setWsUi(kind, text) {
    $('#ws-dot').className = `dot dot-${kind}`;
    $('#ws-label').textContent = text;
  }

  function connectWebSocket() {
    disconnectWebSocket();
    if (!state.user) return;

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${location.host}/ws/events`;
    setWsUi('warn', 'WS 连接中...');

    const ws = new WebSocket(url);
    state.ws = ws;

    ws.onopen = () => {
      state.wsBackoffMs = 4000;
      setWsUi('online', 'WS 实时推送中');
    };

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
      } else if (msg.type === 'auto_rate_completed') {
        toast(`订单 ${msg.order_id} 已完成自动好评`, 'success');
        refreshCurrentView(true);
      } else if (msg.type === 'red_flower_sent') {
        toast(`订单 ${msg.order_id} 已自动发送求小红花`, 'success');
        refreshCurrentView(true);
      } else if (msg.type === 'chat_replied') {
        if (state.view === 'rules' || state.view === 'dashboard') {
          refreshCurrentView(true);
        }
      }
    };

    ws.onclose = () => {
      if (!state.user) return;
      setWsUi('muted', 'WS 重连中...');
      const delay = state.wsBackoffMs;
      state.wsBackoffMs = Math.min(30000, Math.round(state.wsBackoffMs * 1.8));
      state.wsRetryTimer = setTimeout(async () => {
        if (!state.user) return;
        try {
          const res = await fetch('/api/v1/auth/me', { credentials: 'same-origin' });
          if (res.status === 401 || res.status === 403) {
            toast('登录会话已失效，请重新登录', 'warn');
            showAuthScreen('login');
            return;
          }
        } catch (_) {}
        if (state.user) connectWebSocket();
      }, delay);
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
    state.qrPollSeq += 1;
    if (state.qrPollTimer) {
      clearTimeout(state.qrPollTimer);
      state.qrPollTimer = null;
    }
  }

  function stopDesktopInstallPoll() {
    if (state.desktopInstallPoll) {
      clearTimeout(state.desktopInstallPoll);
      state.desktopInstallPoll = null;
    }
  }

  function closeModal() {
    state.modalSeq += 1;
    stopQrPolling();
    stopDesktopInstallPoll();
    $('#modal-backdrop').classList.add('hidden');
  }

  // --------------------------------------------------------------------------
  // Navigation & Global Refresh
  // --------------------------------------------------------------------------
  const VIEW_META = {
    dashboard: ['概览', '在线账号、今日自动发货、库存预警与待处理订单总览'],
    accounts: ['账号与售后', '真实闲鱼账号管理、自动好评（延迟10秒）、自动求小红花与独立代理'],
    items: ['商品与 SKU', '一键同步闲鱼商品、单商品开启/关闭自动发货及 SKU 独立绑卡'],
    cards: ['卡密仓库', '卡密池分组、批量去重加密导入与商品 SKU 发货绑定'],
    rules: ['回复 & AI', '商品专属规则、关键词/正则、RAG 知识库与会话托管'],
    orders: ['订单与发货', '自动发货流水状态机、自动好评与求小红花记录、异常一键补发'],
    users: ['用户管理', '管理系统用户、角色权限、启用/禁用与密码重置（管理员专属）'],
    invites: ['邀请码管理', '生成、分发与作废注册邀请码，追溯核销记录（管理员专属）'],
  };

  function openSidebar() {
    $('#sidebar').classList.add('open');
    const bd = $('#sidebar-backdrop');
    if (bd) {
      bd.classList.remove('hidden');
      requestAnimationFrame(() => bd.classList.add('visible'));
    }
  }

  function closeSidebar() {
    $('#sidebar').classList.remove('open');
    const bd = $('#sidebar-backdrop');
    if (bd) {
      bd.classList.remove('visible');
      setTimeout(() => {
        if (!$('#sidebar').classList.contains('open')) bd.classList.add('hidden');
      }, 260);
    }
  }

  function renderViewNow(view) {
    if (view === 'dashboard') {
      if (state.overview) renderDashboard();
      else $('#content').innerHTML = '<div class="loading-box">正在加载概览数据...</div>';
    } else if (view === 'accounts') {
      if (state.loadedViews.accounts || state.accounts.length || state.overview) renderAccounts();
      else $('#content').innerHTML = '<div class="loading-box">正在加载账号列表...</div>';
    } else if (view === 'items') {
      if (state.loadedViews.items) renderItems();
      else $('#content').innerHTML = '<div class="loading-box">正在加载商品与 SKU...</div>';
    } else if (view === 'cards') {
      if (state.loadedViews.cards || state.cardGroups.length) renderCards();
      else $('#content').innerHTML = '<div class="loading-box">正在加载卡密仓库...</div>';
    } else if (view === 'rules') {
      if (state.loadedViews.rules) renderRules();
      else $('#content').innerHTML = '<div class="loading-box">正在加载回复规则与会话...</div>';
    } else if (view === 'orders') {
      if (state.loadedViews.orders) renderOrders();
      else $('#content').innerHTML = '<div class="loading-box">正在加载订单流水...</div>';
    } else if (view === 'users' && isAdmin()) {
      if (state.loadedViews.users) renderUsers();
      else $('#content').innerHTML = '<div class="loading-box">正在加载用户列表...</div>';
    } else if (view === 'invites' && isAdmin()) {
      if (state.loadedViews.invites) renderInvites();
      else $('#content').innerHTML = '<div class="loading-box">正在加载邀请码列表...</div>';
    }
  }

  function setView(view) {
    if ((view === 'users' || view === 'invites') && !isAdmin()) {
      toast('仅管理员可访问该模块', 'warn');
      view = 'dashboard';
    }
    state.view = view;
    $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    $$('.tabbar-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    const [title, sub] = VIEW_META[view] || ['控制台', ''];
    $('#page-title').textContent = title;
    $('#page-sub').textContent = sub;
    closeSidebar();
    // 立即使用内存缓存秒切视图（0ms 响应），再在后台单波次并发刷新最新数据
    renderViewNow(view);
    window.scrollTo({ top: 0, behavior: 'instant' });
    refreshCurrentView(true, false);
  }

  function updateBadges() {
    const ov = state.overview;
    if (!ov) return;
    const setBadge = (id, mobileId, count) => {
      const el = $(id);
      if (el) {
        if (count > 0) {
          el.textContent = count > 99 ? '99+' : String(count);
          el.classList.remove('hidden');
        } else {
          el.classList.add('hidden');
        }
      }
      const mel = mobileId ? $(mobileId) : null;
      if (mel) mel.classList.toggle('hidden', count <= 0);
    };
    setBadge('#badge-alerts', '#m-badge-alerts', ov.unacknowledged_alerts || 0);
    setBadge('#badge-risk', '#m-badge-risk', (ov.accounts_summary && ov.accounts_summary.risk_paused) || 0);
    setBadge('#badge-orders', '#m-badge-orders', (ov.manual_intervention_orders || 0) + (ov.retry_pending_orders || 0));
    const lowCount = (ov.card_stocks || []).filter((s) => s.available <= s.low_stock_threshold).length;
    setBadge('#badge-lowstock', '#m-badge-lowstock', lowCount);
  }

  async function refreshCurrentView(silent = false, forceGlobal = true) {
    if (!state.user) return;
    const seq = ++state.navSeq;
    const targetView = state.view;
    const now = Date.now();
    // 切换左侧栏时 15 秒内复用全局基础数据（overview/accounts/cardGroups），并将当前页请求合并为单次并发波次
    const needGlobal = forceGlobal || !state.overview || (now - state.lastGlobalAt > 15000);
    const needOverview = needGlobal || targetView === 'dashboard';
    const needAccounts = needGlobal || targetView === 'accounts' || targetView === 'dashboard';
    const needCardGroups = needGlobal || targetView === 'cards' || targetView === 'dashboard';

    try {
      const tasks = {};
      if (needOverview) tasks.overview = api('/api/v1/stats/overview');
      if (needAccounts) tasks.accounts = api('/api/v1/accounts');
      if (needCardGroups) tasks.cardGroups = api('/api/v1/card-groups');

      if (targetView === 'dashboard') {
        tasks.attentionOrders = api('/api/v1/orders?attention=true&limit=20');
        tasks.alerts = api('/api/v1/alerts?unacknowledged=true&limit=20');
      } else if (targetView === 'items') {
        const qs = new URLSearchParams();
        if (state.itemAccountId) qs.set('account_id', state.itemAccountId);
        if (state.itemSearch) qs.set('q', state.itemSearch);
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        tasks.items = api(`/api/v1/items${suffix}`);
        tasks.bindings = api('/api/v1/bindings');
      } else if (targetView === 'cards') {
        tasks.bindings = api('/api/v1/bindings');
      } else if (targetView === 'rules') {
        tasks.rules = api('/api/v1/rules');
        tasks.knowledge = api('/api/v1/knowledge');
        tasks.conversations = api('/api/v1/conversations');
      } else if (targetView === 'orders') {
        if (state.orderFilter === 'post_actions') {
          const pqs = new URLSearchParams({ limit: '100' });
          if (state.orderAccountId) pqs.set('account_id', state.orderAccountId);
          tasks.postActions = api(`/api/v1/post-actions?${pqs.toString()}`);
        } else {
          const qs = new URLSearchParams({ limit: '100' });
          if (state.orderFilter === 'attention') {
            qs.set('attention', 'true');
          } else if (state.orderFilter !== 'all') {
            qs.set('status', state.orderFilter);
          }
          if (state.orderAccountId) qs.set('account_id', state.orderAccountId);
          tasks.orders = api(`/api/v1/orders?${qs.toString()}`);
        }
      } else if (targetView === 'users' && isAdmin()) {
        tasks.adminUsers = api('/api/v1/admin/users');
      } else if (targetView === 'invites' && isAdmin()) {
        tasks.adminInvites = api('/api/v1/admin/invites');
      }

      const keys = Object.keys(tasks);
      const values = await Promise.all(keys.map((k) => tasks[k]));
      if (seq !== state.navSeq || state.view !== targetView) return;

      keys.forEach((k, idx) => {
        state[k] = values[idx];
      });
      if (needOverview && needAccounts && needCardGroups) {
        state.lastGlobalAt = Date.now();
      }
      state.loadedViews[targetView] = true;
      updateBadges();
      renderViewNow(targetView);
    } catch (e) {
      if (seq !== state.navSeq) return;
      const msg = String(e.message || '加载失败');
      if (msg.includes('登录已过期')) return;
      if (!state.loadedViews[targetView]) {
        $('#content').innerHTML = `
          <div class="card">
            <div class="empty-box">
              <div class="text-danger" style="margin-bottom:10px">加载失败：${esc(msg)}</div>
              <button type="button" class="btn btn-primary btn-sm" id="btn-retry-load-view">重新加载</button>
            </div>
          </div>`;
        const retryBtn = $('#btn-retry-load-view');
        if (retryBtn) retryBtn.addEventListener('click', () => refreshCurrentView(false, true));
      }
      if (!silent) {
        toast(`加载失败：${msg}`, 'danger');
      }
    }
  }

  // ==========================================================================
  // VIEW 1: 仪表盘（平衡卡片布局：账号全景 + 紧凑双列卡密库存监控）
  // ==========================================================================
  function renderDashboard() {
    const ov = state.overview;
    if (!ov) return;
    const sum = ov.accounts_summary;
    const lowGroups = state.cardGroups.filter((g) => g.stock.available <= g.low_stock_threshold);
    const totalAvailKeys = state.cardGroups.reduce((acc, g) => acc + (g.stock.available || 0), 0);
    const totalDeliveredKeys = state.cardGroups.reduce((acc, g) => acc + (g.stock.delivered || 0), 0);
    const attentionTotal = ov.manual_intervention_orders + ov.retry_pending_orders;

    const onlineRate = state.accounts.length
      ? `${Math.round((sum.online / state.accounts.length) * 100)}%`
      : '0%';
    const wsConnected = state.ws && state.ws.readyState === WebSocket.OPEN;
    const todayTotal = ov.today_delivered_orders + ov.today_failed_orders;
    const successRate = todayTotal > 0
      ? `${Math.round((ov.today_delivered_orders / todayTotal) * 100)}%`
      : '100%';

    const accountTiles = state.accounts.length
      ? state.accounts.map((a) => `
          <div class="dash-account-tile">
            <div class="dash-account-top">
              <div class="dash-account-id">
                <div class="user-avatar" style="width:36px;height:36px;font-size:14px">${esc((a.nick || a.name || 'A').slice(0, 1).toUpperCase())}</div>
                <div style="min-width:0;flex:1">
                  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                    <strong style="font-size:14px">${esc(a.name)}</strong>
                    ${statusPill(a.status)}
                    <span class="muted mono" style="font-size:11px">#${a.id}</span>
                  </div>
                  <div class="muted" style="font-size:11.5px;margin-top:2px;display:flex;gap:8px;flex-wrap:wrap">
                    <span class="mono">${a.xianyu_user_id ? `UID ${esc(a.xianyu_user_id)}` : '未识别 UID'}</span>
                    <span class="mono">出口 ${esc(a.proxy_safe)}</span>
                    <span>限流 ${a.rate_limit_per_min}/min</span>
                  </div>
                </div>
              </div>
              <div class="actions-cell">
                ${(a.status === 'risk_paused' || !a.has_cookie)
                  ? `<button class="btn btn-primary btn-sm" data-acc-relogin="${a.id}">重新扫码登录</button>`
                  : `<button class="btn btn-soft-primary btn-sm" data-acc-relogin="${a.id}">重新扫码</button>`}
                <button class="btn btn-soft-primary btn-sm" data-dash-aftersales="${a.id}">售后设置</button>
                ${a.status === 'online'
                  ? `<button class="btn btn-secondary btn-sm" data-acc-pause="${a.id}">暂停</button>`
                  : `<button class="btn ${(a.status === 'risk_paused' || !a.has_cookie) ? 'btn-secondary' : 'btn-primary'} btn-sm" data-acc-start="${a.id}">${a.status === 'risk_paused' ? '解除并启动' : '启动'}</button>`}
              </div>
            </div>
            ${a.status_reason ? `<div class="text-warn" style="font-size:12px">${esc(a.status_reason)}</div>` : ''}
            <div class="dash-account-badges">
              <span class="pill ${a.auto_delivery_enabled ? 'pill-success' : 'pill-muted'}">自动发货 ${a.auto_delivery_enabled ? '开' : '关'}</span>
              <span class="pill ${a.auto_reply_enabled ? 'pill-success' : 'pill-muted'}">自动回复 ${a.auto_reply_enabled ? '开' : '关'}</span>
              <span class="pill ${a.ai_enabled ? 'pill-info' : 'pill-muted'}">AI 客服 ${a.ai_enabled ? '开' : '关'}</span>
              <span class="pill ${a.auto_rate_enabled ? 'pill-info' : 'pill-muted'}">自动好评 ${a.auto_rate_enabled ? `${a.auto_rate_delay_secs ?? 10}秒` : '关'}</span>
              <span class="pill ${a.auto_red_flower_enabled ? 'pill-pink' : 'pill-muted'}">自动求小红花 ${a.auto_red_flower_enabled ? '开' : '关'}</span>
            </div>
          </div>`).join('')
      : `<div class="empty-box" style="padding:24px 14px">暂无闲鱼账号，点击下方「新增闲鱼账号」快速扫码接入。</div>`;

    const shownGroups = state.dashStockFilter === 'low' ? lowGroups : state.cardGroups;
    const stockTiles = shownGroups.length
      ? shownGroups.map((g) => {
          const isLow = g.stock.available <= g.low_stock_threshold;
          const total = Math.max(1, g.stock.available + g.stock.allocated + g.stock.delivered);
          const pct = Math.min(100, Math.round((g.stock.available / total) * 100));
          return `
            <div class="dash-stock-tile ${isLow ? 'is-low' : ''}">
              <div class="dash-stock-head">
                <div class="dash-stock-name" title="${esc(g.name)}">${esc(g.name)}</div>
                ${isLow
                  ? `<span class="pill pill-danger" style="padding:1px 7px;font-size:10.5px">低库存</span>`
                  : `<span class="pill pill-success" style="padding:1px 7px;font-size:10.5px">充足</span>`}
              </div>
              <div style="display:flex;align-items:baseline;justify-content:space-between;gap:6px">
                <div class="num">
                  <strong style="font-size:18px" class="${isLow ? 'text-danger' : 'text-success'}">${g.stock.available}</strong>
                  <span class="muted" style="font-size:11px"> / 阈值 ${g.low_stock_threshold}</span>
                </div>
                <span class="muted num" style="font-size:11px">已发 ${g.stock.delivered}</span>
              </div>
              <div class="stock-bar" style="margin-top:0;height:5px"><div class="stock-fill ${isLow ? 'low' : ''}" style="width:${pct}%"></div></div>
              <div class="dash-stock-foot">
                <span>锁 ${g.stock.allocated} · 废 ${g.stock.voided}</span>
                <span class="dash-stock-actions">
                  <button type="button" class="btn btn-ghost btn-sm sku-mini-btn" data-dash-import-group="${g.id}">导入</button>
                  <button type="button" class="btn btn-ghost btn-sm sku-mini-btn" data-dash-keys-group="${g.id}">明细</button>
                </span>
              </div>
            </div>`;
        }).join('')
      : `<div class="empty-box" style="padding:28px 14px">${state.dashStockFilter === 'low' ? '当前无低库存预警分组' : '暂无卡密分组'}</div>`;

    const attentionRows = state.attentionOrders.length
      ? state.attentionOrders.map((o) => `
          <tr>
            <td class="mono">${esc(o.order_id)}</td>
            <td>${esc(accountName(o.account_id))}</td>
            <td>${statusPill(o.status)}</td>
            <td class="muted" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(o.last_error || '')}">${esc(o.last_error || '-')}</td>
            <td><button class="btn btn-primary btn-sm" data-order-retry="${esc(o.order_id)}">手动补发</button></td>
          </tr>`).join('')
      : `<tr><td colspan="5" class="empty-box">当前无异常待处理订单</td></tr>`;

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
      : `<div class="empty-box">暂无未确认告警</div>`;

    const attentionMobile = state.attentionOrders.length
      ? state.attentionOrders.map((o) => `
          <div style="padding:12px 15px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:10px">
            <div style="min-width:0;flex:1">
              <div class="mono" style="font-size:12.5px;font-weight:650">${esc(o.order_id)}</div>
              <div style="display:flex;align-items:center;gap:6px;margin-top:4px;flex-wrap:wrap">${statusPill(o.status)} <span class="muted" style="font-size:11.5px">${esc(accountName(o.account_id))}</span></div>
              ${o.last_error ? `<div class="text-danger" style="font-size:11.5px;margin-top:3px;word-break:break-word">${esc(o.last_error)}</div>` : ''}
            </div>
            <button class="btn btn-primary btn-sm" data-order-retry="${esc(o.order_id)}">补发</button>
          </div>`).join('')
      : `<div class="empty-box">当前无异常待处理订单</div>`;

    const desktopEnvBanner = state.desktopMode && state.desktopEnv && !state.desktopEnv.qr_ready
      ? `
        <div class="desktop-env-banner">
          <div>
            <strong>本机运行环境提示：尚未启用闲鱼扫码登录组件</strong>
            <div class="muted" style="font-size:12px;margin-top:2px">
              所有业务数据已安全保存在本机（<span class="mono">${esc(state.desktopEnv.data_dir)}</span>）。点击右侧按钮可自动检测并一键下载安装 Python 与扫码依赖（约 20 秒完成，无需重启）。
            </div>
          </div>
          <div class="toolbar-group">
            <button type="button" class="btn btn-primary btn-sm" id="btn-dash-env-install">${svgIcon('download', 13)} 一键检测并安装工具</button>
          </div>
        </div>
      `
      : '';

    $('#content').innerHTML = `
      ${desktopEnvBanner}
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
          <div class="kpi-sub">共 ${state.cardGroups.length} 个分组 · 总可用 ${totalAvailKeys} 条</div>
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
            <h2 class="card-title">账号实时在线状态（${state.accounts.length}）</h2>
            <button class="btn btn-ghost btn-sm" data-jump="accounts">管理全部 ${svgIcon('arrow-right', 13)}</button>
          </div>
          <div class="card-body">
            <div class="dash-account-list">${accountTiles}</div>
            <div class="dash-summary-strip">
              <div class="dash-summary-metrics">
                <div class="dash-mini-metric">
                  <div class="dash-mini-metric-label">在线率</div>
                  <div class="dash-mini-metric-val num text-success">${onlineRate}</div>
                </div>
                <div class="dash-mini-metric">
                  <div class="dash-mini-metric-label">实时推送</div>
                  <div class="dash-mini-metric-val ${wsConnected ? 'text-success' : 'muted'}">${wsConnected ? '已连接' : '重连中'}</div>
                </div>
                <div class="dash-mini-metric">
                  <div class="dash-mini-metric-label">今日成功率</div>
                  <div class="dash-mini-metric-val num">${successRate}</div>
                </div>
              </div>
              <div class="dash-quick-grid">
                <button type="button" class="dash-quick-btn" id="btn-dash-add-acc">${svgIcon('plus', 13)} 新增账号</button>
                <button type="button" class="dash-quick-btn" data-jump="items">商品与 SKU</button>
                <button type="button" class="dash-quick-btn" data-jump="cards">卡密仓库</button>
              </div>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">卡密库存监控与预警</h2>
            <div class="toolbar-group">
              <div class="tabs">
                <button type="button" class="tab-btn ${state.dashStockFilter === 'all' ? 'active' : ''}" data-dstock="all">全部 (${state.cardGroups.length})</button>
                <button type="button" class="tab-btn ${state.dashStockFilter === 'low' ? 'active' : ''}" data-dstock="low">低库存 (${lowGroups.length})</button>
              </div>
              <button class="btn btn-ghost btn-sm" data-jump="cards">仓库 ${svgIcon('arrow-right', 13)}</button>
            </div>
          </div>
          <div class="card-body">
            <div class="dash-stock-summary">
              <div class="dash-mini-metric">
                <div class="dash-mini-metric-label">卡密分组</div>
                <div class="dash-mini-metric-val num">${state.cardGroups.length}</div>
              </div>
              <div class="dash-mini-metric">
                <div class="dash-mini-metric-label">总可用库存</div>
                <div class="dash-mini-metric-val num text-success">${totalAvailKeys}</div>
              </div>
              <div class="dash-mini-metric">
                <div class="dash-mini-metric-label">低库存预警</div>
                <div class="dash-mini-metric-val num ${lowGroups.length > 0 ? 'text-danger' : ''}">${lowGroups.length}</div>
              </div>
              <div class="dash-mini-metric">
                <div class="dash-mini-metric-label">累计已发</div>
                <div class="dash-mini-metric-val num">${totalDeliveredKeys}</div>
              </div>
            </div>
            <div class="dash-stock-scroll">
              <div class="${shownGroups.length ? 'dash-stock-grid' : ''}">${stockTiles}</div>
            </div>
          </div>
        </section>
      </div>

      <div class="grid-2">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">异常待处理订单提醒</h2>
            ${(isAdmin() || state.desktopMode) ? `<button class="btn btn-secondary btn-sm" id="btn-dash-reconcile">${svgIcon('refresh', 13)} 立即补偿扫描</button>` : ''}
          </div>
          <div class="dash-list-scroll">
            <div class="table-wrap desktop-table-only">
              <table>
                <thead><tr><th>订单号</th><th>账号</th><th>状态</th><th>失败原因</th><th>操作</th></tr></thead>
                <tbody>${attentionRows}</tbody>
              </table>
            </div>
            <div class="mobile-cards-only" style="gap:0">${attentionMobile}</div>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">未确认风控与系统告警（${state.alerts.length}）</h2>
          </div>
          <div class="dash-list-scroll">${alertItems}</div>
        </section>
      </div>
    `;

    $$('[data-jump]').forEach((el) => el.addEventListener('click', () => setView(el.dataset.jump)));
    $('#kpi-attention').addEventListener('click', () => {
      state.orderFilter = 'attention';
      setView('orders');
    });
    const addAccBtn = $('#btn-dash-add-acc');
    if (addAccBtn) addAccBtn.addEventListener('click', () => openAccountModal(null));
    $$('[data-dash-aftersales]').forEach((b) => b.addEventListener('click', () => {
      const acc = state.accounts.find((x) => x.id === Number(b.dataset.dashAftersales));
      if (acc) openAutoAfterSalesModal(acc);
    }));
    $$('[data-dstock]').forEach((b) => b.addEventListener('click', () => {
      state.dashStockFilter = b.dataset.dstock;
      renderDashboard();
    }));
    $$('[data-dash-import-group]').forEach((b) => b.addEventListener('click', () => {
      openImportCardsModal(Number(b.dataset.dashImportGroup));
    }));
    $$('[data-dash-keys-group]').forEach((b) => b.addEventListener('click', () => {
      openCardKeysModal(Number(b.dataset.dashKeysGroup));
    }));
    const dashEnvBtn = $('#btn-dash-env-install');
    if (dashEnvBtn) dashEnvBtn.addEventListener('click', () => openDesktopEnvModal());
    const recBtn = $('#btn-dash-reconcile');
    if (recBtn) recBtn.addEventListener('click', triggerReconcile);
    bindAccountQuickActions();
    bindOrderRetryButtons();
    bindAlertAckButtons();
  }

  // ==========================================================================
  // VIEW 2: 账号与售后自动化（Apple 卡片布局 + iOS 开关 + 自动好评 + 自动求小红花）
  // ==========================================================================
  function renderAccounts() {
    const cards = state.accounts.length
      ? state.accounts.map((a) => {
          const rateDelay = a.auto_rate_delay_secs ?? 10;
          const rateText = a.auto_rate_content || DEFAULT_AUTO_RATE_TEXT;
          const flowerDelay = a.auto_red_flower_delay_secs ?? 5;
          const flowerTriggerLabel = a.auto_red_flower_trigger === 'after_confirm' ? '确认收货后' : '发货完成后';

          return `
            <article class="apple-entity-card">
              <div class="entity-header">
                <div class="entity-main">
                  <div class="user-avatar" style="width:42px;height:42px;font-size:15px">${esc((a.nick || a.name || 'A').slice(0, 1).toUpperCase())}</div>
                  <div style="min-width:0;flex:1">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                      <strong style="font-size:15.5px">${esc(a.name)}</strong>
                      ${statusPill(a.status)}
                      ${a.nick && a.nick !== a.name ? `<span class="pill pill-muted">${esc(a.nick)}</span>` : ''}
                      <span class="muted mono" style="font-size:11.5px">#${a.id}</span>
                      ${isAdmin() && a.owner_username ? `<span class="pill pill-info">@${esc(a.owner_username)}</span>` : ''}
                    </div>
                    <div class="muted" style="font-size:12px;margin-top:4px;display:flex;gap:10px;flex-wrap:wrap">
                      <span class="mono">${a.xianyu_user_id ? `UID: ${esc(a.xianyu_user_id)}` : '未识别 UID'}</span>
                      <span>${a.has_cookie ? '<span class="text-success">加密凭据已就绪</span>' : '<span class="text-warn">未配置 Cookie</span>'}</span>
                      <span class="mono">出口：${esc(a.proxy_safe)}</span>
                      <span>限流 ${a.rate_limit_per_min}/min</span>
                    </div>
                    ${a.status_reason ? `<div class="text-warn" style="font-size:12px;margin-top:4px">${esc(a.status_reason)}</div>` : ''}
                  </div>
                </div>
                <div class="entity-controls">
                  ${(a.status === 'risk_paused' || !a.has_cookie)
                    ? `<button class="btn btn-primary btn-sm" data-acc-relogin="${a.id}">重新扫码登录</button>`
                    : `<button class="btn btn-soft-primary btn-sm" data-acc-relogin="${a.id}">重新扫码</button>`}
                  ${a.status === 'online'
                    ? `<button class="btn btn-secondary btn-sm" data-acc-pause="${a.id}">暂停运行</button>`
                    : `<button class="btn ${(a.status === 'risk_paused' || !a.has_cookie) ? 'btn-secondary' : 'btn-primary'} btn-sm" data-acc-start="${a.id}">${a.status === 'risk_paused' ? '解除熔断并上线' : '立即上线'}</button>`}
                  <button class="btn btn-soft-primary btn-sm" data-acc-aftersales="${a.id}">好评与小红花</button>
                </div>
              </div>

              <div class="auto-feature-grid">
                <div class="auto-feature-tile">
                  <div class="auto-feature-meta">
                    <div class="auto-feature-title">自动发卡发货</div>
                    <div class="auto-feature-sub">延迟 ${a.delivery_delay_min_ms}~${a.delivery_delay_max_ms}ms</div>
                  </div>
                  <button type="button" class="ios-switch ${a.auto_delivery_enabled ? 'on' : ''}" role="switch" aria-checked="${a.auto_delivery_enabled}" aria-label="切换自动发货"
                    data-acc-toggle="auto_delivery_enabled" data-id="${a.id}" data-val="${a.auto_delivery_enabled}"></button>
                </div>

                <div class="auto-feature-tile">
                  <div class="auto-feature-meta">
                    <div class="auto-feature-title">自动回复</div>
                    <div class="auto-feature-sub">冷却 ${a.manual_takeover_minutes} 分钟</div>
                  </div>
                  <button type="button" class="ios-switch ${a.auto_reply_enabled ? 'on' : ''}" role="switch" aria-checked="${a.auto_reply_enabled}" aria-label="切换自动回复"
                    data-acc-toggle="auto_reply_enabled" data-id="${a.id}" data-val="${a.auto_reply_enabled}"></button>
                </div>

                <div class="auto-feature-tile">
                  <div class="auto-feature-meta">
                    <div class="auto-feature-title">AI 智能客服</div>
                    <div class="auto-feature-sub">规则未命中时接管</div>
                  </div>
                  <button type="button" class="ios-switch blue ${a.ai_enabled ? 'on' : ''}" role="switch" aria-checked="${a.ai_enabled}" aria-label="切换AI客服"
                    data-acc-toggle="ai_enabled" data-id="${a.id}" data-val="${a.ai_enabled}"></button>
                </div>

                <div class="auto-feature-tile">
                  <div class="auto-feature-meta">
                    <div class="auto-feature-title">自动好评 <span class="pill pill-info" style="padding:1px 6px;font-size:10.5px">${rateDelay}秒</span></div>
                    <div class="auto-feature-sub" title="${esc(rateText)}">买家评论后 · ${esc(rateText)}</div>
                  </div>
                  <button type="button" class="ios-switch ${a.auto_rate_enabled ? 'on' : ''}" role="switch" aria-checked="${a.auto_rate_enabled}" aria-label="切换自动好评"
                    data-acc-toggle="auto_rate_enabled" data-id="${a.id}" data-val="${a.auto_rate_enabled}"></button>
                </div>

                <div class="auto-feature-tile">
                  <div class="auto-feature-meta">
                    <div class="auto-feature-title">自动求小红花</div>
                    <div class="auto-feature-sub">${flowerTriggerLabel} ${flowerDelay}秒</div>
                  </div>
                  <button type="button" class="ios-switch pink ${a.auto_red_flower_enabled ? 'on' : ''}" role="switch" aria-checked="${a.auto_red_flower_enabled}" aria-label="切换自动求小红花"
                    data-acc-toggle="auto_red_flower_enabled" data-id="${a.id}" data-val="${a.auto_red_flower_enabled}"></button>
                </div>
              </div>

              <div class="entity-footer">
                <div class="actions-cell">
                  <button class="btn btn-secondary btn-sm" data-acc-edit="${a.id}">编辑配置</button>
                  <button class="btn btn-secondary btn-sm" data-acc-items="${a.id}">商品策略</button>
                  <button class="btn btn-secondary btn-sm" data-acc-msg="${a.id}">人工代发</button>
                  <button class="btn btn-secondary btn-sm" data-acc-logs="${a.id}">风控日志</button>
                </div>
                <button class="btn btn-ghost btn-sm text-danger" data-acc-del="${a.id}">删除账号</button>
              </div>
            </article>`;
        }).join('')
      : `<div class="card"><div class="empty-box">暂无闲鱼账号，点击「+ 新增账号」通过闲鱼扫码或粘贴 Cookie 快速接入。</div></div>`;

    $('#content').innerHTML = `
      <div class="toolbar">
        <div class="toolbar-group muted">共 <strong>${state.accounts.length}</strong> 个闲鱼账号 · 所有开关实时热生效（支持自动好评延迟与自动求小红花）</div>
        <div class="toolbar-group">
          <button class="btn btn-primary" id="btn-new-account">+ 新增账号</button>
        </div>
      </div>

      <div class="apple-card-list">${cards}</div>
    `;

    $('#btn-new-account').addEventListener('click', () => openAccountModal(null));
    bindAccountQuickActions();
    $$('[data-acc-aftersales]').forEach((b) => b.addEventListener('click', () => {
      const acc = state.accounts.find((x) => x.id === Number(b.dataset.accAftersales));
      if (acc) openAutoAfterSalesModal(acc);
    }));
    $$('[data-acc-edit]').forEach((b) => b.addEventListener('click', () => {
      const acc = state.accounts.find((x) => x.id === Number(b.dataset.accEdit));
      if (acc) openAccountModal(acc);
    }));
    $$('[data-acc-items]').forEach((b) => b.addEventListener('click', () => openAccountItemsModal(Number(b.dataset.accItems))));
    $$('[data-acc-msg]').forEach((b) => b.addEventListener('click', () => openManualMessageModal(Number(b.dataset.accMsg))));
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
      b.disabled = true;
      b.classList.toggle('on', next);
      try {
        await api(`/api/v1/accounts/${id}`, { method: 'PATCH', body: { [field]: next } });
        const names = {
          auto_delivery_enabled: '自动发货',
          auto_reply_enabled: '自动回复',
          ai_enabled: 'AI 智能客服',
          auto_rate_enabled: '自动好评',
          auto_red_flower_enabled: '自动求小红花',
        };
        toast(`${names[field] || '设置'}已${next ? '开启' : '关闭'}`, 'success');
        refreshCurrentView(true);
      } catch (e) {
        b.classList.toggle('on', !next);
        toast(`更新失败：${e.message}`, 'danger');
      } finally {
        b.disabled = false;
      }
    }));
  }

  function openAutoAfterSalesModal(acc) {
    const rateDelay = acc.auto_rate_delay_secs ?? 10;
    const rateContent = acc.auto_rate_content || DEFAULT_AUTO_RATE_TEXT;
    const flowerDelay = acc.auto_red_flower_delay_secs ?? 5;
    const flowerTrigger = acc.auto_red_flower_trigger || 'after_delivery';

    showModal({
      title: `自动好评与求小红花设置 · ${acc.name}`,
      bodyHtml: `
        <form id="aftersales-form">
          <div class="settings-group">
            <h3 class="settings-group-title">自动好评（买家评论后自动回评）</h3>
            <label class="ios-row-toggle">
              <div class="ios-row-toggle-info">
                <div class="ios-row-toggle-title">开启自动好评</div>
                <div class="ios-row-toggle-desc">监测到买家发表评论/评价后，按设定延迟自动提交五星好评（实时推送 + 定时轮询双保险）</div>
              </div>
              <input class="ios-checkbox" type="checkbox" name="auto_rate_enabled" ${acc.auto_rate_enabled ? 'checked' : ''} />
            </label>

            <div class="field">
              <label>买家评论后延迟好评时间（秒）</label>
              <input name="auto_rate_delay_secs" id="as-rate-delay" type="number" min="0" max="3600" value="${rateDelay}" />
              <div class="preset-row">
                ${[[5, '5 秒'], [10, '10 秒（推荐）'], [30, '30 秒'], [60, '60 秒']]
                  .map(([v, lbl]) => `<button type="button" class="preset-chip" data-set-rate-delay="${v}">${lbl}</button>`).join('')}
              </div>
            </div>

            <div class="field" style="margin-bottom:0">
              <label>自定义好评文案 *</label>
              <textarea name="auto_rate_content" id="as-rate-content" rows="3" maxlength="500" placeholder="输入自动回复给买家的好评评语...">${esc(rateContent)}</textarea>
              <div class="preset-row">
                ${RATE_TEXT_PRESETS.map((p, idx) => `<button type="button" class="preset-chip" data-rate-preset="${idx}">${esc(p.label)}</button>`).join('')}
              </div>
            </div>
          </div>

          <div class="settings-group" style="margin-bottom:0">
            <h3 class="settings-group-title">自动求小红花</h3>
            <label class="ios-row-toggle">
              <div class="ios-row-toggle-info">
                <div class="ios-row-toggle-title">开启自动求小红花</div>
                <div class="ios-row-toggle-desc">自动调用闲鱼官方求小红花互动接口，每笔订单严格幂等仅发送一次</div>
              </div>
              <input class="ios-checkbox" type="checkbox" name="auto_red_flower_enabled" ${acc.auto_red_flower_enabled ? 'checked' : ''} />
            </label>

            <div class="field-row">
              <div class="field" style="margin-bottom:0">
                <label>自动触发时机</label>
                <select name="auto_red_flower_trigger">
                  <option value="after_delivery" ${flowerTrigger === 'after_delivery' ? 'selected' : ''}>自动发货完成后（推荐）</option>
                  <option value="after_confirm" ${flowerTrigger === 'after_confirm' ? 'selected' : ''}>买家确认收货后</option>
                </select>
              </div>
              <div class="field" style="margin-bottom:0">
                <label>触发后延迟（秒）</label>
                <input name="auto_red_flower_delay_secs" id="as-flower-delay" type="number" min="0" max="3600" value="${flowerDelay}" />
              </div>
            </div>
          </div>
        </form>
      `,
      footerHtml: `
        <button type="button" class="btn btn-ghost" data-modal-close>取消</button>
        <button type="button" class="btn btn-primary" id="btn-save-aftersales">保存并立即生效</button>
      `,
      onMount: () => {
        $$('[data-set-rate-delay]').forEach((b) => b.addEventListener('click', () => {
          $('#as-rate-delay').value = b.dataset.setRateDelay;
        }));
        $$('[data-rate-preset]').forEach((b) => b.addEventListener('click', () => {
          const preset = RATE_TEXT_PRESETS[Number(b.dataset.ratePreset)];
          if (preset) $('#as-rate-content').value = preset.text;
        }));
        $('#btn-save-aftersales').addEventListener('click', async () => {
          const f = $('#aftersales-form');
          const fd = new FormData(f);
          const content = String(fd.get('auto_rate_content') || '').trim();
          if (!content) return toast('请填写自定义好评文案', 'warn');
          try {
            await api(`/api/v1/accounts/${acc.id}`, {
              method: 'PATCH',
              body: {
                auto_rate_enabled: f.elements.auto_rate_enabled.checked,
                auto_rate_delay_secs: Math.max(0, Number(fd.get('auto_rate_delay_secs') || 10)),
                auto_rate_content: content,
                auto_red_flower_enabled: f.elements.auto_red_flower_enabled.checked,
                auto_red_flower_delay_secs: Math.max(0, Number(fd.get('auto_red_flower_delay_secs') || 5)),
                auto_red_flower_trigger: String(fd.get('auto_red_flower_trigger') || 'after_delivery'),
              },
            });
            toast('自动好评与求小红花配置已生效', 'success');
            closeModal();
            refreshCurrentView();
          } catch (e) {
            toast(`保存失败：${e.message}`, 'danger');
          }
        });
      },
    });
  }

  async function openAccountModal(acc) {
    const isEdit = !!acc;
    stopQrPolling();

    const caps = await api('/api/v1/qr/capabilities').catch(() => ({
      sidecar_enabled: state.sidecarEnabled,
      refresher_kind: 'manual',
    }));

    let qrTicket = null;
    let qrNick = null;
    let qrUid = null;
    let activeSessionToken = null;
    let activeExpiresAt = 0;

    showModal({
      title: isEdit ? `编辑账号：${acc.name} (#${acc.id})` : '新增闲鱼账号（真实 Web 协议）',
      size: 'modal-lg',
      bodyHtml: `
        <form id="acc-form">
          <div class="field-row">
            <div class="field">
              <label>账号备注名 * <span class="muted" style="font-weight:400">（扫码后可自动填充昵称）</span></label>
              <input name="name" id="acc-name-input" type="text" required value="${esc(acc ? acc.name : '')}" placeholder="如：主力虚拟卡店" />
            </div>
            <div class="field">
              <label>独立代理 URL ${isEdit ? `（当前：${esc(acc.proxy_safe)}；留空不改，填 direct 切回直连）` : '（可选，留空为直连）'}</label>
              <input name="proxy_url" id="acc-proxy-input" type="text" placeholder="direct 或 http://user:pass@ip:port 或 socks5://..." />
            </div>
          </div>

          <div class="qr-panel">
            <div class="toolbar" style="margin-bottom:10px">
              <div class="tabs">
                <button type="button" class="tab-btn ${caps.sidecar_enabled ? 'active' : ''}" id="tab-login-qr">闲鱼扫码登录</button>
                <button type="button" class="tab-btn ${caps.sidecar_enabled ? '' : 'active'}" id="tab-login-cookie">手动粘贴 Cookie</button>
              </div>
              <span class="pill ${caps.sidecar_enabled ? 'pill-success' : 'pill-warn'}">
                ${caps.sidecar_enabled ? '扫码浏览器服务已就绪' : '扫码服务未启用'}
              </span>
            </div>

            <div id="pane-login-qr" class="${caps.sidecar_enabled ? '' : 'hidden'}">
              <div class="toolbar-group" style="gap:8px;flex-wrap:wrap">
                <button type="button" class="btn btn-primary btn-sm" id="btn-start-real-qr" ${caps.sidecar_enabled ? '' : 'disabled'}>获取闲鱼登录二维码</button>
                <span class="muted" style="font-size:12px">打开手机闲鱼 App 扫码确认，自动安全提取 Cookie、用户 ID（unb）与昵称</span>
              </div>
              ${!caps.sidecar_enabled && (caps.desktop_mode || state.desktopMode) ? `
                <div class="qr-desktop-callout">
                  <div>
                    <strong>尚未安装本地闲鱼扫码运行组件</strong>
                    <div class="muted" style="font-size:12px">系统可自动下载便携版 Python 与扫码依赖并立即热启用，全程免手动配置。</div>
                  </div>
                  <button type="button" class="btn btn-primary btn-sm" id="btn-qr-open-env-install">${svgIcon('download', 13)} 一键安装扫码组件</button>
                </div>
              ` : ''}

              <div class="qr-stage hidden" id="qr-stage">
                <div class="pill pill-warn hidden" id="qr-verify-badge" style="margin-bottom:8px">安全人脸核验二维码（请再次用手机闲鱼扫码）</div>
                <img class="qr-img hidden" id="qr-img" alt="闲鱼登录二维码" />
                <div id="qr-status-line" style="font-weight:600;font-size:13px">正在获取闲鱼官方登录二维码...</div>
                <div class="muted" id="qr-countdown" style="font-size:12px"></div>
                <div class="hidden" id="qr-fallback-box" style="margin-top:8px">
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-switch-cookie-tab">改用「手动粘贴 Cookie」</button>
                </div>
              </div>

              <div class="qr-result-card hidden" id="qr-result-card">
                <div style="display:flex;justify-content:space-between;align-items:center">
                  <strong class="text-success">扫码登录成功，已安全提取账号凭据</strong>
                  <button type="button" class="btn btn-ghost btn-sm" id="btn-qr-reset">重新扫码</button>
                </div>
                <div class="qr-kv-grid" id="qr-kv-grid"></div>
                <div class="qr-keys-wrap" id="qr-keys-wrap"></div>
                <div class="muted" style="font-size:11.5px;margin-top:6px">
                  原始 Cookie 明文已暂存于服务端内存一次性票据（10 分钟有效），保存时直接 AES-256-GCM 加密落库，全程不暴露于浏览器。
                </div>
              </div>
            </div>

            <div id="pane-login-cookie" class="${caps.sidecar_enabled ? 'hidden' : ''}">
              <div class="field" style="margin-bottom:0">
                <label>闲鱼 Web Cookie ${isEdit ? '（留空表示不修改现有加密 Cookie）' : ''}</label>
                <textarea name="cookie" placeholder="从浏览器 goofish.com 复制完整 Cookie，需包含 unb、cookie2、_m_h5_tk 等字段"></textarea>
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
            ${isEdit ? `<label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="enabled" ${acc.enabled ? 'checked' : ''} /> 启用账号托管</label>` : ''}
            <label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="auto_delivery_enabled" ${!acc || acc.auto_delivery_enabled ? 'checked' : ''} /> 开启自动发货</label>
            <label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="auto_reply_enabled" ${!acc || acc.auto_reply_enabled ? 'checked' : ''} /> 开启自动回复</label>
            <label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="ai_enabled" ${acc && acc.ai_enabled ? 'checked' : ''} /> 开启 AI 客服</label>
            <label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="auto_rate_enabled" ${acc && acc.auto_rate_enabled ? 'checked' : ''} /> 开启自动好评</label>
            <label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="auto_red_flower_enabled" ${acc && acc.auto_red_flower_enabled ? 'checked' : ''} /> 开启自动求小红花</label>
            ${!isEdit
              ? `<label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="auto_start" checked /> 创建后立即上线</label>`
              : (acc.status !== 'online'
                ? `<label class="checkbox-label"><input class="ios-checkbox" type="checkbox" name="auto_start" checked /> 保存后自动解除熔断并上线</label>`
                : '')}
          </div>
          <div class="settings-group" style="margin-bottom:0">
            <h4 class="settings-group-title">自动好评与求小红花参数</h4>
            <div class="field-row-3">
              <div class="field">
                <label>好评延迟（秒）</label>
                <input name="auto_rate_delay_secs" type="number" min="0" max="3600" value="${acc ? (acc.auto_rate_delay_secs ?? 10) : 10}" />
              </div>
              <div class="field">
                <label>求小红花时机</label>
                <select name="auto_red_flower_trigger">
                  <option value="after_delivery" ${!acc || acc.auto_red_flower_trigger !== 'after_confirm' ? 'selected' : ''}>发货完成后</option>
                  <option value="after_confirm" ${acc && acc.auto_red_flower_trigger === 'after_confirm' ? 'selected' : ''}>确认收货后</option>
                </select>
              </div>
              <div class="field">
                <label>求花延迟（秒）</label>
                <input name="auto_red_flower_delay_secs" type="number" min="0" max="3600" value="${acc ? (acc.auto_red_flower_delay_secs ?? 5) : 5}" />
              </div>
            </div>
            <div class="field" style="margin-bottom:0">
              <label>自定义好评文案</label>
              <textarea name="auto_rate_content" rows="2" maxlength="500" placeholder="买家评论后自动发送的好评文案">${esc(acc && acc.auto_rate_content ? acc.auto_rate_content : DEFAULT_AUTO_RATE_TEXT)}</textarea>
            </div>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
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
        $('#btn-switch-cookie-tab').addEventListener('click', () => {
          stopQrPolling();
          switchLoginTab('cookie');
        });
        const qrEnvBtn = $('#btn-qr-open-env-install');
        if (qrEnvBtn) {
          qrEnvBtn.addEventListener('click', () => {
            openDesktopEnvModal('sidecar_deps');
          });
        }

        $('#btn-start-real-qr').addEventListener('click', async () => {
          stopQrPolling();
          qrTicket = null;
          qrNick = null;
          qrUid = null;
          let lastVerifyQrUri = null;
          $('#qr-result-card').classList.add('hidden');
          $('#qr-stage').classList.remove('hidden');
          $('#qr-img').classList.add('hidden');
          $('#qr-verify-badge').classList.add('hidden');
          $('#qr-fallback-box').classList.add('hidden');
          $('#qr-status-line').className = '';
          $('#qr-status-line').textContent = '正在获取闲鱼官方登录二维码...';
          $('#qr-countdown').textContent = '';

          const proxyUrl = String($('#acc-proxy-input').value || '').trim();
          try {
            const res = await api('/api/v1/qr/start', {
              method: 'POST',
              body: {
                account_id: acc ? acc.id : null,
                proxy_url: proxyUrl || null,
              },
            });
            activeSessionToken = res.session_token;
            activeExpiresAt = res.expires_at_ms || (Date.now() + 240_000);
            if (res.qr_image_data_uri) {
              $('#qr-img').src = res.qr_image_data_uri;
              $('#qr-img').classList.remove('hidden');
            }
            $('#qr-status-line').textContent = '请打开手机「闲鱼 App」扫描上方二维码并确认登录';

            const pollSeq = state.qrPollSeq;
            const tickPoll = async () => {
              if (pollSeq !== state.qrPollSeq) return;
              const remainSec = Math.max(0, Math.ceil((activeExpiresAt - Date.now()) / 1000));
              const cdEl = $('#qr-countdown');
              if (cdEl) cdEl.textContent = remainSec > 0 ? `二维码有效期剩余 ${remainSec} 秒` : '二维码已过期';

              try {
                const st = await api(`/api/v1/qr/${encodeURIComponent(activeSessionToken)}`);
                if (pollSeq !== state.qrPollSeq) return;
                if (st.status === 'scanned') {
                  $('#qr-status-line').className = 'text-info';
                  $('#qr-status-line').textContent = '已扫码，请在手机闲鱼 App 中点击「确认登录」';
                } else if (st.status === 'verification_required') {
                  $('#qr-status-line').className = 'text-warn';
                  $('#qr-status-line').textContent = st.message || '检测到异地安全核验，请使用闲鱼 App 扫描人脸核验二维码';
                  if (st.expires_at_ms) {
                    activeExpiresAt = st.expires_at_ms;
                  }
                  if (st.qr_image_data_uri) {
                    $('#qr-verify-badge').classList.remove('hidden');
                    if (lastVerifyQrUri !== st.qr_image_data_uri) {
                      lastVerifyQrUri = st.qr_image_data_uri;
                      $('#qr-img').src = st.qr_image_data_uri;
                      $('#qr-img').classList.remove('hidden');
                      toast('触发异地人脸核验：请用手机闲鱼扫描上方新出现的人脸核验二维码', 'warn');
                    }
                  }
                } else if (st.status === 'failed') {
                  stopQrPolling();
                  $('#qr-verify-badge').classList.add('hidden');
                  $('#qr-status-line').className = 'text-danger';
                  $('#qr-status-line').textContent = `${st.message || '扫码登录已取消或失败，请重新获取二维码'}`;
                  $('#qr-fallback-box').classList.remove('hidden');
                  toast(st.message || '扫码登录未完成', 'warn');
                  return;
                } else if (st.status === 'expired') {
                  stopQrPolling();
                  $('#qr-verify-badge').classList.add('hidden');
                  $('#qr-status-line').className = 'text-warn';
                  $('#qr-status-line').textContent = '二维码已过期，请点击上方按钮重新获取';
                  return;
                } else if (st.status === 'confirmed') {
                  stopQrPolling();
                  qrTicket = st.login_ticket;
                  qrNick = st.nick || null;
                  qrUid = st.xianyu_user_id || null;
                  const nameInput = $('#acc-name-input');
                  if (nameInput && !nameInput.value.trim()) {
                    nameInput.value = qrNick || (qrUid ? `闲鱼_${qrUid}` : '闲鱼新账号');
                  }
                  $('#qr-stage').classList.add('hidden');
                  $('#qr-kv-grid').innerHTML = `
                    <div><span class="muted">平台用户 ID（unb）：</span><strong class="mono">${esc(qrUid || '未识别')}</strong></div>
                    <div><span class="muted">闲鱼昵称：</span><strong>${esc(qrNick || '未识别')}</strong></div>
                    <div><span class="muted">捕获 Cookie 项数：</span><strong>${st.cookie_count || 0} 项</strong></div>
                    <div><span class="muted">核心凭据校验：</span>${st.has_core_cookies ? '<span class="text-success">完整（含 unb / cookie2）</span>' : '<span class="text-warn">缺少部分核心字段</span>'}</div>
                  `;
                  $('#qr-keys-wrap').innerHTML = (st.cookie_keys || [])
                    .map((k) => `<span class="pill pill-info mono">${esc(k)}</span>`)
                    .join('');
                  $('#qr-result-card').classList.remove('hidden');
                  toast('闲鱼扫码成功！请点击底部按钮保存账号。', 'success');
                  return;
                }
                if (pollSeq === state.qrPollSeq) {
                  state.qrPollTimer = setTimeout(tickPoll, 1500);
                }
              } catch (err) {
                if (pollSeq !== state.qrPollSeq) return;
                stopQrPolling();
                $('#qr-status-line').className = 'text-danger';
                $('#qr-status-line').textContent = `轮询中断：${err.message}`;
              }
            };
            tickPoll();
          } catch (e) {
            $('#qr-status-line').className = 'text-danger';
            $('#qr-status-line').textContent = `获取二维码失败：${e.message}`;
            toast(e.message, 'warn');
          }
        });

        $('#btn-qr-reset').addEventListener('click', () => {
          qrTicket = null;
          qrNick = null;
          qrUid = null;
          $('#qr-result-card').classList.add('hidden');
          $('#qr-stage').classList.add('hidden');
        });

        $('#btn-save-account').addEventListener('click', async () => {
          const f = $('#acc-form');
          const fd = new FormData(f);
          const name = String(fd.get('name') || '').trim();
          if (!name) return toast('请填写账号备注名', 'warn');

          const payload = {
            name,
            protocol_kind: 'web',
            reply_delay_min_ms: Number(fd.get('reply_delay_min_ms') || 0),
            reply_delay_max_ms: Number(fd.get('reply_delay_max_ms') || 0),
            delivery_delay_min_ms: Number(fd.get('delivery_delay_min_ms') || 0),
            delivery_delay_max_ms: Number(fd.get('delivery_delay_max_ms') || 0),
            rate_limit_per_min: Number(fd.get('rate_limit_per_min') || 20),
            manual_takeover_minutes: Number(fd.get('manual_takeover_minutes') || 30),
            auto_delivery_enabled: f.elements.auto_delivery_enabled.checked,
            auto_reply_enabled: f.elements.auto_reply_enabled.checked,
            ai_enabled: f.elements.ai_enabled.checked,
            auto_rate_enabled: f.elements.auto_rate_enabled.checked,
            auto_rate_delay_secs: Math.max(0, Number(fd.get('auto_rate_delay_secs') || 10)),
            auto_rate_content: String(fd.get('auto_rate_content') || '').trim() || DEFAULT_AUTO_RATE_TEXT,
            auto_red_flower_enabled: f.elements.auto_red_flower_enabled.checked,
            auto_red_flower_delay_secs: Math.max(0, Number(fd.get('auto_red_flower_delay_secs') || 5)),
            auto_red_flower_trigger: String(fd.get('auto_red_flower_trigger') || 'after_delivery'),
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
          if (isEdit && f.elements.enabled) payload.enabled = f.elements.enabled.checked;
          if (f.elements.auto_start) payload.auto_start = f.elements.auto_start.checked;

          try {
            if (isEdit) {
              await api(`/api/v1/accounts/${acc.id}`, { method: 'PATCH', body: payload });
              toast(payload.auto_start ? '账号凭据已更新并正在自动上线' : '账号配置已更新并热重载', 'success');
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

  /**
   * 原账号一键「重新扫码登录 / 更新 Cookie」并自动恢复上线（完整保留 SKU 卡密绑定、回复规则与售后配置）。
   */
  async function openAccountReloginModal(acc) {
    stopQrPolling();
    const caps = await api('/api/v1/qr/capabilities').catch(() => ({
      sidecar_enabled: state.sidecarEnabled,
      refresher_kind: 'manual',
    }));

    let pendingTicket = null;
    let pendingNick = null;
    let pendingUid = null;
    let activeSessionToken = null;
    let activeExpiresAt = 0;

    showModal({
      title: `重新扫码登录 · ${acc.name} (#${acc.id})`,
      size: 'modal-md',
      bodyHtml: `
        <div class="invite-notice" style="margin-bottom:14px">
          <strong>原账号无损续登：</strong>重新登录后，已绑定的 <strong>商品与 SKU 卡密库、单品发货开关、自动回复、AI 客服、自动好评与求小红花</strong> 将 100% 完整保留并自动解除熔断恢复上线，无需删除账号。
        </div>
        <div class="muted" style="font-size:12px;margin-bottom:12px;display:flex;gap:12px;flex-wrap:wrap">
          <span>原账号：<strong style="color:var(--text)">${esc(acc.name)}</strong></span>
          <span class="mono">原 UID：${esc(acc.xianyu_user_id || '未识别')}</span>
          <span class="mono">自动沿用出口：${esc(acc.proxy_safe)}</span>
        </div>

        <div class="qr-panel" style="margin-bottom:0">
          <div class="toolbar" style="margin-bottom:10px">
            <div class="tabs">
              <button type="button" class="tab-btn ${caps.sidecar_enabled ? 'active' : ''}" id="relogin-tab-qr">闲鱼扫码登录</button>
              <button type="button" class="tab-btn ${caps.sidecar_enabled ? '' : 'active'}" id="relogin-tab-cookie">手动粘贴 Cookie</button>
            </div>
            <span class="pill ${caps.sidecar_enabled ? 'pill-success' : 'pill-warn'}">
              ${caps.sidecar_enabled ? '扫码服务已就绪' : '扫码服务未启用'}
            </span>
          </div>

          <div id="relogin-pane-qr" class="${caps.sidecar_enabled ? '' : 'hidden'}">
            ${!caps.sidecar_enabled && (caps.desktop_mode || state.desktopMode) ? `
              <div class="qr-desktop-callout" style="margin-bottom:10px">
                <div>
                  <strong>尚未安装本地闲鱼扫码运行组件</strong>
                  <div class="muted" style="font-size:12px">点击右侧按钮一键下载安装便携版 Python 与扫码依赖后立即启用。</div>
                </div>
                <button type="button" class="btn btn-primary btn-sm" id="btn-relogin-open-env">${svgIcon('download', 13)} 一键安装</button>
              </div>
            ` : ''}

            <div class="qr-stage" id="relogin-qr-stage">
              <div class="pill pill-warn hidden" id="relogin-verify-badge" style="margin-bottom:8px">安全人脸核验二维码（请再次用手机闲鱼扫码）</div>
              <img class="qr-img hidden" id="relogin-qr-img" alt="闲鱼重新登录二维码" />
              <div id="relogin-qr-status" style="font-weight:600;font-size:13px">${caps.sidecar_enabled ? '正在获取闲鱼官方登录二维码...' : '当前未启用扫码服务，请切换至「手动粘贴 Cookie」'}</div>
              <div class="muted" id="relogin-qr-countdown" style="font-size:12px"></div>
              <div class="toolbar-group" style="margin-top:10px;justify-content:center">
                <button type="button" class="btn btn-secondary btn-sm ${caps.sidecar_enabled ? '' : 'hidden'}" id="btn-relogin-refresh-qr">${svgIcon('refresh', 13)} 重新获取二维码</button>
                <button type="button" class="btn btn-ghost btn-sm" id="btn-relogin-to-cookie">改用手动粘贴 Cookie</button>
              </div>
            </div>

            <div class="qr-result-card hidden" id="relogin-mismatch-card" style="border-color:var(--warn)">
              <div style="font-weight:650;margin-bottom:6px" class="text-warn">检测到扫码账号与原账号 UID 不一致</div>
              <div class="muted" style="font-size:12.5px;line-height:1.6" id="relogin-mismatch-desc"></div>
              <div class="toolbar-group" style="margin-top:12px">
                <button type="button" class="btn btn-secondary btn-sm" id="btn-relogin-rescan">换号重新扫码</button>
                <button type="button" class="btn btn-primary btn-sm" id="btn-relogin-force-apply">确认覆盖原账号并上线</button>
              </div>
            </div>
          </div>

          <div id="relogin-pane-cookie" class="${caps.sidecar_enabled ? 'hidden' : ''}">
            <div class="field" style="margin-bottom:10px">
              <label>粘贴最新闲鱼 Web Cookie</label>
              <textarea id="relogin-cookie-input" rows="4" placeholder="从浏览器 goofish.com 复制完整 Cookie，需包含 unb、cookie2、_m_h5_tk 等字段"></textarea>
            </div>
            <button type="button" class="btn btn-primary btn-block" id="btn-relogin-save-cookie">保存新 Cookie 并立即恢复上线</button>
          </div>
        </div>
      `,
      footerHtml: `<button type="button" class="btn btn-ghost" data-modal-close>关闭</button>`,
      onMount: () => {
        const switchTab = (tab) => {
          $('#relogin-tab-qr').classList.toggle('active', tab === 'qr');
          $('#relogin-tab-cookie').classList.toggle('active', tab === 'cookie');
          $('#relogin-pane-qr').classList.toggle('hidden', tab !== 'qr');
          $('#relogin-pane-cookie').classList.toggle('hidden', tab !== 'cookie');
          if (tab !== 'qr') stopQrPolling();
        };
        $('#relogin-tab-qr').addEventListener('click', () => {
          switchTab('qr');
          if (caps.sidecar_enabled && !activeSessionToken) startReloginQr();
        });
        $('#relogin-tab-cookie').addEventListener('click', () => switchTab('cookie'));
        $('#btn-relogin-to-cookie').addEventListener('click', () => switchTab('cookie'));
        const envBtn = $('#btn-relogin-open-env');
        if (envBtn) envBtn.addEventListener('click', () => openDesktopEnvModal('sidecar_deps'));

        const applyTicketAndResume = async (ticket, nick) => {
          $('#relogin-qr-status').className = 'text-info';
          $('#relogin-qr-status').textContent = '扫码成功！正在加密保存新凭据并自动恢复上线...';
          $('#relogin-qr-stage').classList.remove('hidden');
          $('#relogin-mismatch-card').classList.add('hidden');
          try {
            const payload = {
              qr_login_ticket: ticket,
              enabled: true,
              auto_start: true,
            };
            if (nick) payload.nick = nick;
            await api(`/api/v1/accounts/${acc.id}`, { method: 'PATCH', body: payload });
            toast(`账号 [${acc.name}] 已重新扫码并自动恢复上线，原有 SKU 卡密绑定与全部功能继续生效`, 'success');
            closeModal();
            setTimeout(() => refreshCurrentView(true), 250);
          } catch (e) {
            $('#relogin-qr-status').className = 'text-danger';
            $('#relogin-qr-status').textContent = `保存凭据失败：${e.message}`;
            toast(`续登失败：${e.message}`, 'danger');
          }
        };

        const startReloginQr = async () => {
          stopQrPolling();
          pendingTicket = null;
          pendingNick = null;
          pendingUid = null;
          activeSessionToken = null;
          let lastVerifyQrUri = null;
          $('#relogin-mismatch-card').classList.add('hidden');
          $('#relogin-qr-stage').classList.remove('hidden');
          $('#relogin-qr-img').classList.add('hidden');
          $('#relogin-verify-badge').classList.add('hidden');
          $('#relogin-qr-status').className = '';
          $('#relogin-qr-status').textContent = '正在获取闲鱼官方登录二维码...';
          $('#relogin-qr-countdown').textContent = '';

          try {
            const res = await api('/api/v1/qr/start', {
              method: 'POST',
              body: { account_id: acc.id },
            });
            activeSessionToken = res.session_token;
            activeExpiresAt = res.expires_at_ms || (Date.now() + 240_000);
            if (res.qr_image_data_uri) {
              $('#relogin-qr-img').src = res.qr_image_data_uri;
              $('#relogin-qr-img').classList.remove('hidden');
            }
            $('#relogin-qr-status').textContent = '请打开手机「闲鱼 App」扫描上方二维码并确认登录';

            const pollSeq = state.qrPollSeq;
            const tickPoll = async () => {
              if (pollSeq !== state.qrPollSeq) return;
              const remainSec = Math.max(0, Math.ceil((activeExpiresAt - Date.now()) / 1000));
              const cdEl = $('#relogin-qr-countdown');
              if (cdEl) cdEl.textContent = remainSec > 0 ? `二维码有效期剩余 ${remainSec} 秒` : '二维码已过期';

              try {
                const st = await api(`/api/v1/qr/${encodeURIComponent(activeSessionToken)}`);
                if (pollSeq !== state.qrPollSeq) return;
                if (st.status === 'scanned') {
                  $('#relogin-qr-status').className = 'text-info';
                  $('#relogin-qr-status').textContent = '已扫码，请在手机闲鱼 App 中点击「确认登录」';
                } else if (st.status === 'verification_required') {
                  $('#relogin-qr-status').className = 'text-warn';
                  $('#relogin-qr-status').textContent = st.message || '检测到异地安全核验，请用手机闲鱼扫描上方人脸核验二维码';
                  if (st.expires_at_ms) activeExpiresAt = st.expires_at_ms;
                  if (st.qr_image_data_uri) {
                    $('#relogin-verify-badge').classList.remove('hidden');
                    if (lastVerifyQrUri !== st.qr_image_data_uri) {
                      lastVerifyQrUri = st.qr_image_data_uri;
                      $('#relogin-qr-img').src = st.qr_image_data_uri;
                      $('#relogin-qr-img').classList.remove('hidden');
                      toast('请扫描上方安全人脸核验二维码完成验证', 'warn');
                    }
                  }
                } else if (st.status === 'failed') {
                  stopQrPolling();
                  activeSessionToken = null;
                  $('#relogin-verify-badge').classList.add('hidden');
                  $('#relogin-qr-status').className = 'text-danger';
                  $('#relogin-qr-status').textContent = st.message || '扫码登录已取消或失败，请点击重新获取二维码';
                  return;
                } else if (st.status === 'expired') {
                  stopQrPolling();
                  activeSessionToken = null;
                  $('#relogin-verify-badge').classList.add('hidden');
                  $('#relogin-qr-status').className = 'text-warn';
                  $('#relogin-qr-status').textContent = '二维码已过期，请点击下方「重新获取二维码」';
                  return;
                } else if (st.status === 'confirmed') {
                  stopQrPolling();
                  activeSessionToken = null;
                  pendingTicket = st.login_ticket;
                  pendingNick = st.nick || null;
                  pendingUid = st.xianyu_user_id || null;

                  // 防误扫保护：若扫到了不同的闲鱼 UID，先弹确认提示避免误覆盖原店铺
                  if (acc.xianyu_user_id && pendingUid && acc.xianyu_user_id !== pendingUid) {
                    $('#relogin-qr-stage').classList.add('hidden');
                    $('#relogin-mismatch-desc').innerHTML = `
                      当前账号原 UID 为 <strong class="mono">${esc(acc.xianyu_user_id)}</strong>，
                      刚才扫码登录的闲鱼号 UID 为 <strong class="mono">${esc(pendingUid)}</strong>${pendingNick ? `（${esc(pendingNick)}）` : ''}。<br/>
                      如果误扫了其他闲鱼账号，请点击「换号重新扫码」；若确认覆盖原账号登录态，请点击「确认覆盖原账号并上线」。
                    `;
                    $('#relogin-mismatch-card').classList.remove('hidden');
                    toast('检测到扫码账号 UID 与原账号不一致，请确认', 'warn');
                    return;
                  }
                  await applyTicketAndResume(pendingTicket, pendingNick);
                  return;
                }
                if (pollSeq === state.qrPollSeq) {
                  state.qrPollTimer = setTimeout(tickPoll, 1500);
                }
              } catch (err) {
                if (pollSeq !== state.qrPollSeq) return;
                stopQrPolling();
                activeSessionToken = null;
                $('#relogin-qr-status').className = 'text-danger';
                $('#relogin-qr-status').textContent = `轮询中断：${err.message}`;
              }
            };
            tickPoll();
          } catch (e) {
            $('#relogin-qr-status').className = 'text-danger';
            $('#relogin-qr-status').textContent = `获取二维码失败：${e.message}`;
            toast(e.message, 'warn');
          }
        };

        $('#btn-relogin-refresh-qr').addEventListener('click', startReloginQr);
        $('#btn-relogin-rescan').addEventListener('click', startReloginQr);
        $('#btn-relogin-force-apply').addEventListener('click', async () => {
          if (!pendingTicket) return;
          await applyTicketAndResume(pendingTicket, pendingNick);
        });

        $('#btn-relogin-save-cookie').addEventListener('click', async () => {
          const raw = String($('#relogin-cookie-input').value || '').trim();
          if (!raw) return toast('请先粘贴完整闲鱼 Cookie', 'warn');
          const btn = $('#btn-relogin-save-cookie');
          btn.disabled = true;
          try {
            await api(`/api/v1/accounts/${acc.id}`, {
              method: 'PATCH',
              body: { cookie: raw, enabled: true, auto_start: true },
            });
            toast(`账号 [${acc.name}] Cookie 已更新并自动恢复上线，原有 SKU 卡密绑定继续生效`, 'success');
            closeModal();
            setTimeout(() => refreshCurrentView(true), 250);
          } catch (e) {
            toast(`更新失败：${e.message}`, 'danger');
            btn.disabled = false;
          }
        });

        if (caps.sidecar_enabled) {
          startReloginQr();
        }
      },
    });
  }

  function openManualMessageModal(accountId) {
    showModal({
      title: `人工代发消息 · ${accountName(accountId)}`,
      bodyHtml: `
        <form id="manual-msg-form">
          <p class="help-text">通过该闲鱼账号向指定买家发送消息，发送成功后将自动激活该会话的人工接管冷却期。</p>
          <div class="field-row">
            <div class="field"><label>会话 ID（session_id）*</label><input name="session_id" type="text" required placeholder="如 1234567890" /></div>
            <div class="field"><label>买家 ID（buyer_id）*</label><input name="buyer_id" type="text" required placeholder="如 2200123456" /></div>
          </div>
          <div class="field"><label>消息内容 *</label><textarea name="text" required placeholder="请输入要发送给买家的消息内容"></textarea></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-send-manual-msg">立即发送</button>
      `,
      onMount: () => {
        $('#btn-send-manual-msg').addEventListener('click', async () => {
          const fd = new FormData($('#manual-msg-form'));
          const session_id = String(fd.get('session_id') || '').trim();
          const buyer_id = String(fd.get('buyer_id') || '').trim();
          const text = String(fd.get('text') || '').trim();
          if (!session_id || !buyer_id || !text) return toast('请完整填写会话 ID、买家 ID 和消息内容', 'warn');
          try {
            await api(`/api/v1/accounts/${accountId}/messages`, {
              method: 'POST',
              body: { session_id, buyer_id, text },
            });
            toast('人工消息已发送', 'success');
            closeModal();
          } catch (e) { toast(`发送失败：${e.message}`, 'danger'); }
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
        : `<div class="empty-box">该账号暂无风控或异常告警记录</div>`;

      showModal({
        title: `风控与告警日志 · ${accountName(accountId)}`,
        size: 'modal-lg',
        bodyHtml: body,
        footerHtml: `<button class="btn btn-secondary" data-modal-close>关闭</button>`,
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
              <td>
                <strong>${esc(it.title)}</strong>
                ${it.skus && it.skus.length ? `<div class="muted" style="font-size:11.5px">${it.skus.length} 个 SKU</div>` : ''}
              </td>
              <td>
                <button type="button" class="ios-switch ${it.auto_delivery_enabled ? 'on' : ''}" role="switch"
                  aria-checked="${!!it.auto_delivery_enabled}" aria-label="切换商品自动发货"
                  data-modal-item-delivery="${esc(it.item_id)}" data-val="${!!it.auto_delivery_enabled}"></button>
              </td>
              <td>${it.require_confirmation ? `<span class="pill pill-warn">需确认 (${esc(it.confirmation_keywords.join('/'))})</span>` : '<span class="pill pill-muted">直接发卡</span>'}</td>
              <td>${it.ai_enabled === null ? '继承账号' : (it.ai_enabled ? '<span class="text-success">开启</span>' : '<span class="muted">关闭</span>')}</td>
              <td class="actions-cell">
                <button type="button" class="btn btn-secondary btn-sm" data-modal-item-detail="${esc(it.item_id)}">详情/SKU</button>
                <button type="button" class="btn btn-ghost btn-sm" data-modal-item-fill="${esc(it.item_id)}">填入编辑</button>
              </td>
            </tr>`).join('')
        : `<tr><td colspan="6" class="empty-box">暂未同步或配置商品，点击下方「从闲鱼同步商品」或前往左侧「商品与 SKU」一键拉取。</td></tr>`;

      showModal({
        title: `商品档案与防刷确认配置 · ${accountName(accountId)}`,
        size: 'modal-lg',
        bodyHtml: `
          <div class="toolbar" style="margin-bottom:10px">
            <span class="muted" style="font-size:12px">共 ${items.length} 件商品（支持直接切换单商品自动发货开关或查看 SKU ID 绑卡）</span>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-modal-sync-items">${svgIcon('refresh', 13)} 从闲鱼同步在售商品</button>
          </div>
          <div class="table-wrap" style="margin-bottom:16px;border:1px solid var(--border);border-radius:12px">
            <table>
              <thead><tr><th>商品 ID</th><th>商品标题</th><th>自动发货</th><th>确认防刷</th><th>商品 AI 开关</th><th>操作</th></tr></thead>
              <tbody>${listHtml}</tbody>
            </table>
          </div>
          <form id="item-form">
            <div class="field-row">
              <div class="field"><label>商品 ID *</label><input name="item_id" type="text" required placeholder="输入闲鱼商品 ID" /></div>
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
          <button class="btn btn-ghost" data-modal-close>关闭</button>
          <button class="btn btn-primary" id="btn-save-item">保存商品配置</button>
        `,
        onMount: () => {
          $('#btn-modal-sync-items').addEventListener('click', async () => {
            const btn = $('#btn-modal-sync-items');
            btn.disabled = true;
            btn.textContent = '正在拉取闲鱼商品...';
            try {
              const res = await api(`/api/v1/accounts/${accountId}/items/sync`, {
                method: 'POST',
                body: { max_pages: 3, page_size: 20, fetch_details: false },
              });
              toast(`同步完成：拉取 ${res.fetched_count} 件商品（来源：${res.source === 'seller' ? '鱼小铺' : '个人闲鱼'}）`, 'success');
              openAccountItemsModal(accountId);
            } catch (e) {
              toast(`同步失败：${e.message}`, 'danger');
              btn.disabled = false;
              btn.innerHTML = `${svgIcon('refresh', 13)} 从闲鱼同步在售商品`;
            }
          });

          $$('[data-modal-item-delivery]').forEach((b) => b.addEventListener('click', async () => {
            const itemId = b.dataset.modalItemDelivery;
            const next = b.dataset.val !== 'true';
            b.disabled = true;
            b.classList.toggle('on', next);
            try {
              await api(`/api/v1/accounts/${accountId}/items/${encodeURIComponent(itemId)}`, {
                method: 'PATCH',
                body: { auto_delivery_enabled: next },
              });
              b.dataset.val = String(next);
              b.setAttribute('aria-checked', String(next));
              const found = items.find((x) => x.item_id === itemId);
              if (found) found.auto_delivery_enabled = next;
              const f = $('#item-form');
              if (f && f.elements.item_id.value.trim() === itemId) {
                f.elements.auto_delivery_enabled.checked = next;
              }
              toast(`商品 ${itemId} 自动发货已${next ? '开启' : '关闭'}`, 'success');
              if (state.view === 'items') refreshCurrentView(true);
            } catch (e) {
              b.classList.toggle('on', !next);
              toast(`切换失败：${e.message}`, 'danger');
            } finally {
              b.disabled = false;
            }
          }));

          $$('[data-modal-item-detail]').forEach((b) => b.addEventListener('click', () => {
            openItemDetailModal(accountId, b.dataset.modalItemDetail, false);
          }));

          $$('[data-modal-item-fill]').forEach((b) => b.addEventListener('click', () => {
            const found = items.find((x) => x.item_id === b.dataset.modalItemFill);
            if (!found) return;
            const f = $('#item-form');
            f.elements.item_id.value = found.item_id;
            f.elements.title.value = found.title || '';
            f.elements.knowledge.value = found.knowledge || '';
            f.elements.ai_enabled.value = found.ai_enabled === null ? 'inherit' : String(found.ai_enabled);
            f.elements.confirmation_keywords.value = (found.confirmation_keywords || []).join(',');
            f.elements.confirmation_prompt.value = found.confirmation_prompt || '';
            f.elements.require_confirmation.checked = !!found.require_confirmation;
            f.elements.auto_delivery_enabled.checked = !!found.auto_delivery_enabled;
            f.elements.auto_reply_enabled.checked = !!found.auto_reply_enabled;
            toast(`已载入商品 ${found.item_id} 到下方表单`, 'info');
          }));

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
              if (state.view === 'items') refreshCurrentView(true);
              openAccountItemsModal(accountId);
            } catch (e) { toast(`保存失败：${e.message}`, 'danger'); }
          });
        },
      });
    } catch (e) { toast(`加载商品失败：${e.message}`, 'danger'); }
  }

  // ==========================================================================
  // VIEW 2.5: 商品与 SKU 详情管理（Apple 卡片布局 + 单商品自动发货 iOS 开关）
  // ==========================================================================
  function renderItems() {
    const selectedAccId = state.itemAccountId || (state.accounts[0] ? String(state.accounts[0].id) : '');
    const accFilterOpts = `<option value="">全部账号 (${state.accounts.length})</option>` +
      state.accounts.map((a) => `<option value="${a.id}" ${String(state.itemAccountId) === String(a.id) ? 'selected' : ''}>${esc(a.name)} (#${a.id})</option>`).join('');
    const actionAccOpts = state.accounts.map((a) => `<option value="${a.id}" ${selectedAccId === String(a.id) ? 'selected' : ''}>${esc(a.name)} (#${a.id})</option>`).join('');

    const itemCards = state.items.length
      ? state.items.map((it) => {
          const thumb = safeImgUrl(it.image_url);
          const skus = Array.isArray(it.skus) ? it.skus : [];
          const fallbackBinding = findSkuBinding(it.account_id, it.item_id, null);
          const isAutoOn = !!it.auto_delivery_enabled;
          const bindCount = it.binding_count || 0;

          const skuPanelHtml = skus.length
            ? `<div class="sku-inline-list">
                ${skus.map((s) => {
                  const b = findSkuBinding(it.account_id, it.item_id, s);
                  return `
                    <div class="sku-inline-row">
                      <div style="min-width:0;flex:1">
                        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                          <strong>${esc(s.spec_text)}</strong>
                          <span class="num text-info" style="font-weight:600">${esc(fmtPriceCents(s.price_cents))}</span>
                          <span class="num muted" style="font-size:11.5px">库存 ${s.quantity !== null && s.quantity !== undefined ? esc(s.quantity) : '-'}</span>
                        </div>
                        <div class="sku-inline-id" style="margin-top:3px">
                          <span class="muted" style="font-size:11px">SKU</span>
                          <code class="mono muted" style="font-size:11.5px">${esc(s.sku_id)}</code>
                          <button type="button" class="btn btn-ghost btn-sm sku-mini-btn" data-copy-text="${esc(s.sku_id)}" data-copy-label="已复制 SKU ID">复制</button>
                        </div>
                      </div>
                      <div class="sku-inline-actions">
                        ${b
                          ? `<span class="pill pill-success" title="绑定键：${esc(b.sku_key)}">已绑：${esc(formatBindingBrief(b))}</span>`
                          : `<span class="pill pill-muted">未绑卡密</span>`}
                        <button type="button" class="btn btn-soft-primary btn-sm sku-mini-btn"
                          data-inline-bind-acc="${it.account_id}"
                          data-inline-bind-item="${esc(it.item_id)}"
                          data-inline-bind-sku="${esc(s.spec_text)}"
                          data-inline-bind-skuid="${esc(s.sku_id)}">配卡密</button>
                      </div>
                    </div>`;
                }).join('')}
              </div>`
            : `<div class="sku-inline-empty">
                <span class="muted" style="font-size:12px">单规格商品（可直接按商品 ID 兜底绑定发卡）</span>
                ${fallbackBinding
                  ? `<span class="pill pill-success">已绑：${esc(formatBindingBrief(fallbackBinding))}</span>`
                  : `<span class="pill pill-muted">未绑卡密</span>`}
                <button type="button" class="btn btn-soft-primary btn-sm sku-mini-btn"
                  data-inline-bind-acc="${it.account_id}"
                  data-inline-bind-item="${esc(it.item_id)}"
                  data-inline-bind-sku=""
                  data-inline-bind-skuid="">绑定发卡</button>
              </div>`;

          return `
            <article class="apple-entity-card">
              <div class="entity-header">
                <div class="entity-main">
                  ${thumb ? `<img class="item-thumb" src="${esc(thumb)}" alt="" loading="lazy" />` : `<div class="item-thumb-placeholder">无图</div>`}
                  <div style="min-width:0;flex:1">
                    <div style="font-weight:650;font-size:15px;line-height:1.38">${esc(it.title || it.item_id)}</div>
                    <div style="display:flex;align-items:center;gap:6px;margin-top:5px;flex-wrap:wrap">
                      ${itemStatusPill(it.status)}
                      <span class="mono muted" style="font-size:11.5px">ID: ${esc(it.item_id)}</span>
                      <button type="button" class="btn btn-ghost btn-sm sku-mini-btn" data-copy-text="${esc(it.item_id)}" data-copy-label="已复制商品 ID">复制</button>
                      <span class="pill pill-muted">${esc(it.account_name || accountName(it.account_id))}</span>
                      ${isAutoOn && bindCount === 0 ? `<span class="pill pill-warn">尚未绑定卡密源</span>` : ''}
                    </div>
                    <div class="muted num" style="font-size:12px;margin-top:5px;display:flex;gap:12px;flex-wrap:wrap">
                      <span>售价 <strong style="color:var(--text)">${esc(itemPriceRangeText(it))}</strong></span>
                      <span>总库存 <strong style="color:var(--text)">${it.quantity !== null && it.quantity !== undefined ? esc(it.quantity) : '-'}</strong></span>
                      <span>SKU <strong>${skus.length}</strong> 项 · 已绑卡 <strong>${bindCount}</strong> 项</span>
                    </div>
                  </div>
                </div>

                <div class="entity-controls">
                  <div class="delivery-switch-box ${isAutoOn ? 'is-on' : 'is-off'}" id="item-sw-box-${it.account_id}-${esc(it.item_id)}">
                    <div class="delivery-switch-text">
                      <strong class="${isAutoOn ? 'text-success' : 'muted'}">自动发货 · ${isAutoOn ? '已开启' : '已关闭'}</strong>
                      <span>${isAutoOn ? '买家付款后自动发卡' : '已暂停该商品自动发货'}</span>
                    </div>
                    <button type="button"
                      class="ios-switch ${isAutoOn ? 'on' : ''}"
                      role="switch"
                      aria-checked="${isAutoOn}"
                      aria-label="开启或关闭商品自动发货"
                      data-item-delivery-acc="${it.account_id}"
                      data-item-delivery-id="${esc(it.item_id)}"
                      data-val="${isAutoOn}"></button>
                  </div>
                </div>
              </div>

              <div class="entity-divider"></div>
              ${skuPanelHtml}

              <div class="entity-footer">
                <div class="muted" style="font-size:11.5px">
                  ${it.require_confirmation ? `确认防刷：开启 (${esc((it.confirmation_keywords || []).join('/'))})` : '确认防刷：直接秒发'}
                  · AI 客服：${it.ai_enabled === null ? '继承账号' : (it.ai_enabled ? '开启' : '关闭')}
                </div>
                <div class="actions-cell">
                  <button type="button" class="btn btn-primary btn-sm" data-item-detail-acc="${it.account_id}" data-item-detail-id="${esc(it.item_id)}">详情 / SKU</button>
                  <button type="button" class="btn btn-secondary btn-sm" data-item-cfg-acc="${it.account_id}">防刷 / AI</button>
                  <button type="button" class="btn btn-secondary btn-sm" data-item-polish-acc="${it.account_id}" data-item-polish-id="${esc(it.item_id)}">擦亮</button>
                </div>
              </div>
            </article>`;
        }).join('')
      : `<div class="card"><div class="empty-box">暂无已同步商品。点击上方「拉取在售商品」一键同步账号在售列表及全部 SKU ID。</div></div>`;

    $('#content').innerHTML = `
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">同步闲鱼商品与 SKU</h2>
          <span class="muted" style="font-size:12px">支持一键同步在售列表，或粘贴商品 ID / 链接实时抓取 SKU 并独立开关自动发货</span>
        </div>
        <div class="card-body">
          <div class="item-query-bar" style="margin-bottom:10px">
            <select id="item-action-account" style="min-width:180px">
              ${actionAccOpts || '<option value="">请先添加闲鱼账号</option>'}
            </select>
            <button type="button" class="btn btn-primary" id="btn-sync-items" ${state.accounts.length ? '' : 'disabled'}>${svgIcon('refresh', 13)} 拉取在售商品</button>
            <button type="button" class="btn btn-secondary" id="btn-sync-items-detail" ${state.accounts.length ? '' : 'disabled'}>${svgIcon('refresh', 13)} 拉取并抓取全部 SKU</button>
          </div>
          <div class="item-query-bar">
            <input type="text" id="item-quick-id" placeholder="输入闲鱼商品 ID 或粘贴链接（如 https://www.goofish.com/item?id=1110082267102）" />
            <button type="button" class="btn btn-secondary" id="btn-fetch-single-item" ${state.accounts.length ? '' : 'disabled'}>获取详情 &amp; SKU</button>
          </div>
        </div>
      </section>

      <div class="toolbar">
        <div class="toolbar-group">
          <select id="item-account-filter">${accFilterOpts}</select>
          <input type="text" id="item-search-input" value="${esc(state.itemSearch)}" placeholder="搜索商品标题 / 商品 ID / SKU ID / 规格..." style="min-width:220px" />
          <button type="button" class="btn btn-secondary btn-sm" id="btn-item-search">筛选</button>
        </div>
        <div class="toolbar-group muted">共 <strong>${state.items.length}</strong> 件商品 · 已开启自动发货 <strong>${state.items.filter((i) => i.auto_delivery_enabled).length}</strong> 件</div>
      </div>

      <div class="apple-card-list">${itemCards}</div>
    `;

    const doSync = async (fetchDetails, btnSel, origLabel) => {
      const accId = Number($('#item-action-account').value || 0);
      if (!accId) return toast('请先选择闲鱼账号', 'warn');
      const btn = $(btnSel);
      btn.disabled = true;
      btn.textContent = fetchDetails ? '正在抓取全部 SKU（请稍候）...' : '正在同步闲鱼商品...';
      try {
        const res = await api(`/api/v1/accounts/${accId}/items/sync`, {
          method: 'POST',
          body: { max_pages: 3, page_size: 20, fetch_details: fetchDetails },
        });
        const srcText = res.source === 'seller' ? '鱼小铺专业版' : '闲鱼个人版';
        const extra = fetchDetails
          ? `，详情补抓 ${res.detail_fetched_count} 件${res.detail_failed_count ? `（${res.detail_failed_count} 件失败）` : ''}`
          : '';
        toast(`同步成功：拉取 ${res.fetched_count} 件（${srcText}）${extra}`, 'success');
        refreshCurrentView();
      } catch (e) {
        toast(`拉取失败：${e.message}`, 'danger');
      } finally {
        btn.disabled = false;
        btn.innerHTML = `${svgIcon('refresh', 13)} ${origLabel}`;
      }
    };

    $('#btn-sync-items').addEventListener('click', () => doSync(false, '#btn-sync-items', '拉取在售商品'));
    $('#btn-sync-items-detail').addEventListener('click', () => doSync(true, '#btn-sync-items-detail', '拉取并抓取全部 SKU'));

    const doSingleFetch = () => {
      const accId = Number($('#item-action-account').value || 0);
      const raw = String($('#item-quick-id').value || '').trim();
      if (!accId) return toast('请先选择闲鱼账号', 'warn');
      if (!raw) return toast('请输入商品 ID 或粘贴闲鱼商品链接', 'warn');
      openItemDetailModal(accId, raw, true);
    };
    $('#btn-fetch-single-item').addEventListener('click', doSingleFetch);
    $('#item-quick-id').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        doSingleFetch();
      }
    });

    $('#item-account-filter').addEventListener('change', (ev) => {
      state.itemAccountId = ev.target.value;
      refreshCurrentView();
    });
    const applySearch = () => {
      state.itemSearch = String($('#item-search-input').value || '').trim();
      refreshCurrentView();
    };
    $('#btn-item-search').addEventListener('click', applySearch);
    $('#item-search-input').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') applySearch();
    });

    // 每个商品独立的自动发货开启/关闭开关
    $$('[data-item-delivery-id]').forEach((b) => b.addEventListener('click', async () => {
      const accId = Number(b.dataset.itemDeliveryAcc);
      const itemId = b.dataset.itemDeliveryId;
      const next = b.dataset.val !== 'true';
      b.disabled = true;
      b.classList.toggle('on', next);
      try {
        await api(`/api/v1/accounts/${accId}/items/${encodeURIComponent(itemId)}`, {
          method: 'PATCH',
          body: { auto_delivery_enabled: next },
        });
        const target = state.items.find((x) => x.account_id === accId && x.item_id === itemId);
        if (target) target.auto_delivery_enabled = next;
        toast(`商品 ${itemId} 自动发货已${next ? '开启' : '关闭'}`, 'success');
        renderItems();
      } catch (e) {
        b.classList.toggle('on', !next);
        toast(`切换自动发货失败：${e.message}`, 'danger');
        b.disabled = false;
      }
    }));

    $$('[data-copy-text]').forEach((b) => b.addEventListener('click', () => {
      copyText(b.dataset.copyText, b.dataset.copyLabel || '已复制');
    }));
    $$('[data-inline-bind-item]').forEach((b) => b.addEventListener('click', () => {
      openUpsertBindingModal({
        account_id: Number(b.dataset.inlineBindAcc),
        item_id: b.dataset.inlineBindItem,
        sku_key: b.dataset.inlineBindSku || '',
        alt_sku_id: b.dataset.inlineBindSkuid || '',
      });
    }));
    $$('[data-item-detail-id]').forEach((b) => b.addEventListener('click', () => {
      openItemDetailModal(Number(b.dataset.itemDetailAcc), b.dataset.itemDetailId, false);
    }));
    $$('[data-item-cfg-acc]').forEach((b) => b.addEventListener('click', () => {
      openAccountItemsModal(Number(b.dataset.itemCfgAcc));
    }));
    $$('[data-item-polish-id]').forEach((b) => b.addEventListener('click', async () => {
      const accId = Number(b.dataset.itemPolishAcc);
      const itemId = b.dataset.itemPolishId;
      b.disabled = true;
      try {
        await api(`/api/v1/accounts/${accId}/items/${encodeURIComponent(itemId)}/polish`, { method: 'POST' });
        toast(`商品 ${itemId} 擦亮成功`, 'success');
      } catch (e) {
        toast(`擦亮失败：${e.message}`, 'danger');
      } finally {
        b.disabled = false;
      }
    }));
  }

  async function openItemDetailModal(accountId, rawItemId, forceRefresh = true) {
    showModal({
      title: `商品详情与 SKU 明细 · ${accountName(accountId)}`,
      size: 'modal-lg',
      bodyHtml: `<div class="loading-box">正在从闲鱼获取商品详情与全部 SKU ID...</div>`,
      footerHtml: `<button class="btn btn-ghost" data-modal-close>关闭</button>`,
    });

    try {
      const res = await api(
        `/api/v1/accounts/${accountId}/items/${encodeURIComponent(rawItemId)}/detail?refresh=${forceRefresh ? 'true' : 'false'}`
      );
      const r = res.remote;
      const bindings = Array.isArray(res.bindings) ? res.bindings : [];
      const skus = Array.isArray(r.skus) ? r.skus : [];
      const imgs = (r.image_urls || []).map(safeImgUrl).filter(Boolean);
      const safeDetailUrl = r.detail_url && r.detail_url.startsWith('https://') ? r.detail_url : '';

      const isSkuBound = (sku) => bindings.find((b) => {
        if (!b.enabled) return false;
        const specVal = sku.spec_text && sku.spec_text.includes(':')
          ? sku.spec_text.split(':').slice(1).join(':').trim()
          : '';
        return b.sku_key === sku.sku_id || b.sku_key === sku.spec_text || (specVal && b.sku_key === specVal);
      });

      const skuRows = skus.length
        ? skus.map((s) => {
            const propsHtml = (s.properties || []).length
              ? s.properties.map((p) => `<span class="pill pill-muted">${esc(p.name ? `${p.name}: ${p.value}` : p.value)}</span>`).join(' ')
              : '<span class="muted">-</span>';
            const bound = isSkuBound(s);
            return `
              <tr>
                <td>
                  <div style="display:flex;align-items:center;gap:6px">
                    <strong class="mono">${esc(s.sku_id)}</strong>
                    <button type="button" class="btn btn-ghost btn-sm" style="padding:1px 6px;font-size:11px" data-copy-text="${esc(s.sku_id)}" data-copy-label="已复制 SKU ID">复制</button>
                  </div>
                  ${s.inventory_id ? `<div class="muted mono" style="font-size:11px">库存ID: ${esc(s.inventory_id)}</div>` : ''}
                </td>
                <td>
                  <div style="display:flex;align-items:center;gap:6px">
                    <strong>${esc(s.spec_text)}</strong>
                    <button type="button" class="btn btn-ghost btn-sm" style="padding:1px 6px;font-size:11px" data-copy-text="${esc(s.spec_text)}" data-copy-label="已复制规格文本">复制</button>
                  </div>
                </td>
                <td>${propsHtml}</td>
                <td class="num"><strong>${esc(fmtPriceCents(s.price_cents))}</strong></td>
                <td class="num">${s.quantity !== null && s.quantity !== undefined ? esc(s.quantity) : '-'}</td>
                <td>${bound ? `<span class="pill pill-success">已绑：${esc(formatBindingBrief(bound))}</span>` : '<span class="pill pill-muted">未绑定</span>'}</td>
                <td class="actions-cell">
                  <button type="button" class="btn btn-primary btn-sm" data-bind-sku-key="${esc(s.spec_text)}" data-bind-alt-skuid="${esc(s.sku_id)}">按规格绑定</button>
                  <button type="button" class="btn btn-secondary btn-sm" data-bind-sku-key="${esc(s.sku_id)}" data-bind-alt-skuid="${esc(s.spec_text)}">按SKU ID绑定</button>
                </td>
              </tr>`;
          }).join('')
        : `<tr><td colspan="7" class="empty-box">该商品为单规格商品（平台未返回多规格 skuList），可直接按商品 ID 兜底绑定发卡。<div style="margin-top:8px"><button type="button" class="btn btn-primary btn-sm" data-bind-sku-key="">绑定该商品兜底发卡</button></div></td></tr>`;

      const bindingSummary = bindings.length
        ? bindings.map((b) => `
            <span class="pill pill-info" style="margin-right:6px;margin-bottom:4px">
              ${b.sku_key ? `SKU: ${esc(b.sku_key)}` : '全部规格兜底'} / ${esc(sourceLabel(b.source_type))}${b.card_group_id ? ` (${esc(groupName(b.card_group_id))})` : ''}
            </span>`).join('')
        : `<span class="muted" style="font-size:12px">暂未绑定自动发货源</span>`;

      const warnBanner = res.warning
        ? `<div class="invite-notice" style="margin-bottom:12px;border-color:var(--warn)">${esc(res.warning)}</div>`
        : '';
      const detailAutoOn = res.local ? !!res.local.auto_delivery_enabled : true;

      showModal({
        title: `商品详情与 SKU 明细 · ${r.item_id}`,
        size: 'modal-lg',
        bodyHtml: `
          ${warnBanner}
          <div class="ios-row-toggle" style="margin-bottom:14px">
            <div class="ios-row-toggle-info">
              <div class="ios-row-toggle-title">该商品自动发货开关</div>
              <div class="ios-row-toggle-desc" id="detail-delivery-desc">${detailAutoOn ? '已开启：买家付款后将自动匹配 SKU 并发卡' : '已关闭：暂停该商品的自动发货流程'}</div>
            </div>
            <button type="button" class="ios-switch ${detailAutoOn ? 'on' : ''}" id="btn-detail-delivery-toggle"
              role="switch" aria-checked="${detailAutoOn}" data-val="${detailAutoOn}"></button>
          </div>
          <div class="item-detail-head">
            <div class="item-gallery">
              ${imgs.length
                ? `<img class="item-gallery-main" id="detail-main-img" src="${esc(imgs[0])}" alt="商品主图" />
                   ${imgs.slice(0, 8).map((u) => `<img class="item-gallery-mini" src="${esc(u)}" data-gallery-src="${esc(u)}" alt="" />`).join('')}`
                : `<div class="item-thumb-placeholder" style="width:180px;height:180px">暂无商品图片</div>`}
            </div>
            <div class="item-detail-meta">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                ${itemStatusPill(r.status)}
                <span class="pill ${res.cached ? 'pill-muted' : 'pill-success'}">${res.cached ? '本地缓存' : '刚刚实时拉取'}</span>
                <span class="pill pill-info">SKU 数：${skus.length}</span>
              </div>
              <h3 style="margin:0;font-size:16px;line-height:1.4">${esc(r.title)}</h3>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <span class="muted">商品 ID：</span>
                <strong class="mono">${esc(r.item_id)}</strong>
                <button type="button" class="btn btn-secondary btn-sm" data-copy-text="${esc(r.item_id)}" data-copy-label="已复制商品 ID">复制商品 ID</button>
                ${safeDetailUrl ? `<a class="btn btn-ghost btn-sm" href="${esc(safeDetailUrl)}" target="_blank" rel="noopener noreferrer">在闲鱼打开 ${svgIcon('external', 12)}</a>` : ''}
              </div>
              <div class="item-meta-grid num">
                <div><span class="muted">当前售价：</span><strong>${esc(r.price_text || fmtPriceCents(r.price_cents))}</strong></div>
                <div><span class="muted">原价：</span><span>${esc(fmtPriceCents(r.original_price_cents))}</span></div>
                <div><span class="muted">总库存：</span><strong>${r.quantity !== null && r.quantity !== undefined ? esc(r.quantity) : '-'}</strong></div>
                <div><span class="muted">浏览 / 想要：</span><span>${r.browse_count ?? '-'} / ${r.want_count ?? '-'}</span></div>
                <div><span class="muted">类目 ID：</span><span class="mono">${esc(r.category_id || '-')}</span></div>
                <div><span class="muted">卖家：</span><span>${esc(r.seller_nick || r.seller_id || '-')}</span></div>
              </div>
              <div>
                <div class="muted" style="font-size:12px;margin-bottom:4px">当前发卡绑定：</div>
                <div>${bindingSummary}</div>
              </div>
            </div>
          </div>

          <h4 style="margin:12px 0 8px">SKU ID 与规格明细（${skus.length} 项）</h4>
          <div class="table-wrap" style="margin-bottom:16px;border:1px solid var(--border);border-radius:8px">
            <table>
              <thead>
                <tr>
                  <th>SKU ID</th>
                  <th>规格文本（订单匹配键）</th>
                  <th>规格属性</th>
                  <th>单价</th>
                  <th>库存</th>
                  <th>绑定</th>
                  <th>快捷发卡绑定</th>
                </tr>
              </thead>
              <tbody>${skuRows}</tbody>
            </table>
          </div>

          <h4 style="margin:12px 0 8px">商品描述原文</h4>
          <div class="item-desc-box">${esc(r.description || '（该商品暂无文字描述）')}</div>
        `,
        footerHtml: `
          <button type="button" class="btn btn-secondary" id="btn-detail-refresh">${svgIcon('refresh', 13)} 实时刷新闲鱼详情</button>
          <button type="button" class="btn btn-secondary" id="btn-detail-config">配置 AI 知识 / 防刷</button>
          <button type="button" class="btn btn-secondary" id="btn-detail-polish">擦亮商品</button>
          <button type="button" class="btn btn-ghost" data-modal-close>关闭</button>
        `,
        onMount: () => {
          const detailSw = $('#btn-detail-delivery-toggle');
          if (detailSw) {
            detailSw.addEventListener('click', async () => {
              const next = detailSw.dataset.val !== 'true';
              detailSw.disabled = true;
              detailSw.classList.toggle('on', next);
              try {
                await api(`/api/v1/accounts/${accountId}/items/${encodeURIComponent(r.item_id)}`, {
                  method: 'PATCH',
                  body: { auto_delivery_enabled: next },
                });
                detailSw.dataset.val = String(next);
                detailSw.setAttribute('aria-checked', String(next));
                const desc = $('#detail-delivery-desc');
                if (desc) desc.textContent = next ? '已开启：买家付款后将自动匹配 SKU 并发卡' : '已关闭：暂停该商品的自动发货流程';
                toast(`商品 ${r.item_id} 自动发货已${next ? '开启' : '关闭'}`, 'success');
                if (state.view === 'items') refreshCurrentView(true);
              } catch (e) {
                detailSw.classList.toggle('on', !next);
                toast(`切换失败：${e.message}`, 'danger');
              } finally {
                detailSw.disabled = false;
              }
            });
          }
          $$('[data-gallery-src]').forEach((img) => img.addEventListener('click', () => {
            const main = $('#detail-main-img');
            if (main) main.src = img.dataset.gallerySrc;
          }));
          $$('[data-copy-text]').forEach((b) => b.addEventListener('click', () => {
            copyText(b.dataset.copyText, b.dataset.copyLabel || '已复制');
          }));
          $$('[data-bind-sku-key]').forEach((b) => b.addEventListener('click', () => {
            openUpsertBindingModal({
              account_id: accountId,
              item_id: r.item_id,
              sku_key: b.dataset.bindSkuKey,
              alt_sku_id: b.dataset.bindAltSkuid || '',
            });
          }));
          $('#btn-detail-refresh').addEventListener('click', () => {
            openItemDetailModal(accountId, r.item_id, true);
          });
          $('#btn-detail-config').addEventListener('click', () => {
            openAccountItemsModal(accountId);
          });
          $('#btn-detail-polish').addEventListener('click', async () => {
            try {
              await api(`/api/v1/accounts/${accountId}/items/${encodeURIComponent(r.item_id)}/polish`, { method: 'POST' });
              toast(`商品 ${r.item_id} 擦亮成功`, 'success');
            } catch (e) {
              toast(`擦亮失败：${e.message}`, 'danger');
            }
          });
        },
      });
      if (!res.cached && state.view === 'items') {
        refreshCurrentView(true);
      }
    } catch (e) {
      showModal({
        title: `获取商品详情失败 · ${accountName(accountId)}`,
        bodyHtml: `<div class="auth-error">${esc(e.message)}</div><p class="help-text" style="margin-top:10px">请确认商品 ID 正确，且该闲鱼账号 Cookie 有效、未触发风控。</p>`,
        footerHtml: `<button class="btn btn-secondary" data-modal-close>关闭</button>`,
      });
    }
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
                  <button class="btn btn-secondary btn-sm" data-edit-group="${g.id}">编辑</button>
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
    $('#btn-new-binding').addEventListener('click', () => openUpsertBindingModal());
    $$('[data-import-group]').forEach((b) => b.addEventListener('click', () => openImportCardsModal(Number(b.dataset.importGroup))));
    $$('[data-view-keys]').forEach((b) => b.addEventListener('click', () => openCardKeysModal(Number(b.dataset.viewKeys))));
    $$('[data-edit-group]').forEach((b) => b.addEventListener('click', () => {
      const grp = state.cardGroups.find((x) => x.id === Number(b.dataset.editGroup));
      if (grp) openEditGroupModal(grp);
    }));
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
            <div class="field"><label>商品 ID</label><input name="item_id" type="text" placeholder="输入闲鱼商品 ID" /></div>
            <div class="field"><label>SKU 规格（空=兜底）</label><input name="sku_key" type="text" placeholder="如 30天会员" /></div>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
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

  function openEditGroupModal(group) {
    showModal({
      title: `编辑卡密分组 · #${group.id}`,
      bodyHtml: `
        <form id="edit-group-form">
          <div class="field-row">
            <div class="field"><label>分组名称 *</label><input name="name" type="text" required value="${esc(group.name)}" /></div>
            <div class="field"><label>低库存告警阈值</label><input name="low_stock_threshold" type="number" min="0" value="${group.low_stock_threshold}" /></div>
          </div>
          <div class="field"><label>备注说明（留空清空备注）</label><input name="description" type="text" value="${esc(group.description || '')}" placeholder="可选描述" /></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-update-group">保存修改</button>
      `,
      onMount: () => {
        $('#btn-update-group').addEventListener('click', async () => {
          const fd = new FormData($('#edit-group-form'));
          const name = String(fd.get('name') || '').trim();
          if (!name) return toast('分组名称不能为空', 'warn');
          try {
            await api(`/api/v1/card-groups/${group.id}`, {
              method: 'PATCH',
              body: {
                name,
                description: String(fd.get('description') || '').trim(),
                low_stock_threshold: Number(fd.get('low_stock_threshold') || 0),
              },
            });
            toast('卡密分组已更新', 'success');
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`更新失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  function openImportCardsModal(groupId) {
    showModal({
      title: `批量导入卡密 · ${groupName(groupId)}`,
      bodyHtml: `
        <form id="import-form">
          <p class="help-text">每行一条卡密，系统将自动去除首尾空白与空行，并以 AES-256-GCM 静态加密入库。默认开启盲索引去重；如需重复添加相同卡密（如 999 份），请开启下方重复开关。</p>
          <div class="field">
            <label>导入批次号（可选）</label>
            <input name="import_batch" type="text" placeholder="如 batch-20261229" />
          </div>
          <label class="ios-row-toggle">
            <div class="ios-row-toggle-info">
              <div class="ios-row-toggle-title">允许重复导入（批量生成相同卡密）</div>
              <div class="ios-row-toggle-desc">开启后跳过去重校验，按设定次数重复写入每条卡密（单次上限 10000 条）</div>
            </div>
            <input class="ios-checkbox" type="checkbox" name="allow_duplicate" id="import-dup-toggle" />
          </label>
          <div id="import-repeat-box" class="hidden">
            <div class="field">
              <label>每条卡密重复添加次数（1~10000）</label>
              <input name="repeat_count" id="import-repeat-count" type="number" min="1" max="10000" value="1" placeholder="例如：999" />
              <div class="preset-row">
                ${[10, 50, 100, 500, 999].map((n) => `<button type="button" class="preset-chip" data-repeat-preset="${n}">${n} 次</button>`).join('')}
              </div>
            </div>
            <div id="import-preview-banner" class="import-preview-banner hidden"></div>
          </div>
          <div class="field">
            <label>卡密列表（一行一条）*</label>
            <textarea name="text" id="import-text-area" rows="8" class="mono" placeholder="每行粘贴一条卡密"></textarea>
          </div>
          <div id="import-result" class="hidden" style="padding:10px 12px;border-radius:10px;background:var(--success-soft);color:var(--success);font-size:13px"></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>关闭</button>
        <button class="btn btn-primary" id="btn-do-import">加密并导入</button>
      `,
      onMount: () => {
        const dupToggle = $('#import-dup-toggle');
        const repeatBox = $('#import-repeat-box');
        const repeatInput = $('#import-repeat-count');
        const textArea = $('#import-text-area');
        const previewEl = $('#import-preview-banner');

        const parseRepeatCount = () => {
          const raw = String(repeatInput.value ?? '').trim();
          if (raw === '' || !/^\d+$/.test(raw)) return null;
          const n = Number(raw);
          return Number.isSafeInteger(n) ? n : null;
        };

        const updatePreview = () => {
          const isDup = dupToggle.checked;
          repeatBox.classList.toggle('hidden', !isDup);
          if (!isDup) {
            previewEl.classList.add('hidden');
            previewEl.classList.remove('is-error');
            return;
          }
          const validLines = String(textArea.value || '')
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter(Boolean).length;
          const cnt = parseRepeatCount();
          if (cnt === null || cnt < 1 || cnt > 10000) {
            previewEl.textContent = '重复次数必须为 1~10000 之间的整数';
            previewEl.classList.add('is-error');
            previewEl.classList.remove('hidden');
            return;
          }
          const total = validLines * cnt;
          if (total > 10000) {
            previewEl.textContent = `当前 ${validLines} 条非空卡密 × 重复 ${cnt} 次 = ${total} 条，已超过单次 10000 条上限`;
            previewEl.classList.add('is-error');
          } else {
            previewEl.textContent = validLines > 0
              ? `预览：${validLines} 条非空卡密 × 重复 ${cnt} 次 = 将新增 ${total} 条可用卡密`
              : `已开启重复模式：每输入 1 条卡密将自动写入 ${cnt} 份`;
            previewEl.classList.remove('is-error');
          }
          previewEl.classList.remove('hidden');
        };

        dupToggle.addEventListener('change', updatePreview);
        repeatInput.addEventListener('input', updatePreview);
        textArea.addEventListener('input', updatePreview);
        $$('[data-repeat-preset]').forEach((b) => b.addEventListener('click', () => {
          repeatInput.value = b.dataset.repeatPreset;
          updatePreview();
        }));
        updatePreview();

        $('#btn-do-import').addEventListener('click', async () => {
          const btn = $('#btn-do-import');
          const fd = new FormData($('#import-form'));
          const text = String(fd.get('text') || '');
          const validLines = text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).length;
          if (!validLines) return toast('请粘贴至少一条卡密', 'warn');
          const allowDuplicate = dupToggle.checked;
          let repeatCount = 1;
          if (allowDuplicate) {
            const parsed = parseRepeatCount();
            if (parsed === null || parsed < 1 || parsed > 10000) {
              updatePreview();
              return toast('重复添加次数必须为 1~10000 之间的整数', 'warn');
            }
            if (validLines * parsed > 10000) {
              updatePreview();
              return toast(`展开总计 ${validLines * parsed} 条，超过单次 10000 条上限`, 'warn');
            }
            repeatCount = parsed;
          } else if (validLines > 10000) {
            return toast('单次最多导入 10000 条非空卡密，请分批导入', 'warn');
          }
          btn.disabled = true;
          btn.textContent = '正在加密导入...';
          try {
            const res = await api(`/api/v1/card-groups/${groupId}/import`, {
              method: 'POST',
              body: {
                text,
                import_batch: String(fd.get('import_batch') || '').trim() || null,
                allow_duplicate: allowDuplicate,
                repeat_count: repeatCount,
              },
            });
            const box = $('#import-result');
            box.textContent = allowDuplicate
              ? `重复导入完成：展开 ${res.total_lines} 条 · 成功新增 ${res.imported} 条 · 跳过空行 ${res.empty_skipped} 行`
              : `导入完成：共 ${res.total_lines} 行 · 新增 ${res.imported} 条 · 重复跳过 ${res.duplicates} 条 · 跳过空行 ${res.empty_skipped} 行`;
            box.classList.remove('hidden');
            toast(`成功导入 ${res.imported} 条卡密`, 'success');
            refreshCurrentView(true);
          } catch (e) {
            toast(`导入失败：${e.message}`, 'danger');
          } finally {
            btn.disabled = false;
            btn.textContent = '加密并导入';
          }
        });
      },
    });
  }

  async function openCardKeysModal(groupId, statusFilter = '', revealAll = false, offset = 0) {
    const seq = ++state.modalSeq;
    const pageSize = 100;
    const safeOffset = Math.max(0, Number(offset) || 0);
    try {
      const qs = new URLSearchParams({ limit: String(pageSize), offset: String(safeOffset) });
      if (statusFilter) qs.set('status', statusFilter);
      if (revealAll) qs.set('reveal', 'true');
      const keys = await api(`/api/v1/card-groups/${groupId}/keys?${qs.toString()}`);
      // 若请求在途期间用户已关闭弹窗或触发了新的弹窗切换，直接丢弃响应，杜绝已关弹窗重新弹出明文
      if (seq !== state.modalSeq) return;

      const plainCache = new Map();
      if (revealAll) {
        keys.forEach((k) => {
          if (typeof k.secret_plain === 'string') plainCache.set(k.id, k.secret_plain);
        });
      }

      const grp = state.cardGroups.find((g) => g.id === groupId);
      const totalEstimate = grp && grp.stock
        ? (statusFilter === 'available' ? grp.stock.available
          : statusFilter === 'allocated' ? grp.stock.allocated
          : statusFilter === 'delivered' ? grp.stock.delivered
          : statusFilter === 'voided' ? grp.stock.voided
          : (grp.stock.available + grp.stock.allocated + grp.stock.delivered + grp.stock.voided))
        : null;
      const hasPrev = safeOffset > 0;
      const hasNext = totalEstimate !== null
        ? (safeOffset + keys.length < totalEstimate)
        : (keys.length === pageSize);
      const pageNum = Math.floor(safeOffset / pageSize) + 1;

      const rows = keys.length
        ? keys.map((k) => {
            const isOpen = revealAll && plainCache.has(k.id);
            const shownSecret = isOpen ? plainCache.get(k.id) : k.secret_masked;
            const canVoid = k.status === 'available' || k.status === 'allocated';
            const canDelete = k.status === 'delivered' || k.status === 'voided';
            return `
              <tr data-key-row="${k.id}">
                <td class="mono">#${k.id}</td>
                <td>
                  <div class="secret-cell">
                    <button type="button"
                      class="eye-btn ${isOpen ? 'is-open' : ''}"
                      data-eye-key="${k.id}"
                      data-open="${isOpen ? 'true' : 'false'}"
                      data-masked="${esc(k.secret_masked)}"
                      title="${isOpen ? '隐藏明文' : '查看明文'}"
                      aria-label="${isOpen ? '隐藏卡密明文' : '查看卡密明文'}">
                      ${svgIcon(isOpen ? 'eye' : 'eye-off', 14)}
                    </button>
                    <span class="secret-value" data-secret-text="${k.id}">${esc(shownSecret)}</span>
                    <button type="button"
                      class="btn btn-ghost btn-sm sku-mini-btn ${isOpen ? '' : 'hidden'}"
                      data-copy-secret="${k.id}"
                      title="复制明文">
                      ${svgIcon('copy', 12)}
                    </button>
                  </div>
                </td>
                <td>${statusPill(k.status)}</td>
                <td class="mono">${esc(k.bound_order_id || '-')}</td>
                <td class="muted">${esc(k.import_batch || '-')}</td>
                <td class="muted">${fmtTime(k.delivered_at || k.allocated_at || k.created_at)}</td>
                <td class="actions-cell">
                  ${canVoid ? `<button type="button" class="btn btn-ghost btn-sm text-danger" data-void-key="${k.id}">作废</button>` : ''}
                  ${canDelete ? `<button type="button" class="btn btn-ghost btn-sm text-danger" data-del-key="${k.id}">${svgIcon('trash', 13)} 删除</button>` : ''}
                </td>
              </tr>`;
          }).join('')
        : `<tr><td colspan="7" class="empty-box">该筛选条件下暂无卡密记录</td></tr>`;

      showModal({
        title: `卡密明细与已发记录 · ${groupName(groupId)}`,
        size: 'modal-lg',
        bodyHtml: `
          <div class="toolbar" style="margin-bottom:12px">
            <div class="tabs">
              ${[['', '全部'], ['available', '可用'], ['allocated', '已锁定'], ['delivered', '已发出'], ['voided', '已作废']]
                .map(([v, lbl]) => `<button type="button" class="tab-btn ${statusFilter === v ? 'active' : ''}" data-key-tab="${v}">${lbl}</button>`).join('')}
            </div>
            <div class="toolbar-group">
              <button type="button" class="btn ${revealAll ? 'btn-soft-primary' : 'btn-secondary'} btn-sm" id="btn-toggle-reveal-all" title="${revealAll ? '隐藏全部卡密明文' : '显示全部卡密明文'}">
                ${svgIcon(revealAll ? 'eye' : 'eye-off', 14)}
                <span>${revealAll ? '隐藏全部明文' : '查看全部明文'}</span>
              </button>
              <button type="button" class="btn btn-secondary btn-sm text-danger" id="btn-cleanup-keys">
                ${svgIcon('trash', 13)} 清理已发/已作废
              </button>
            </div>
          </div>
          <div class="table-wrap" style="border:1px solid var(--border);border-radius:10px">
            <table>
              <thead><tr><th>ID</th><th>卡密（默认脱敏，点击眼睛查看）</th><th>状态</th><th>绑定订单</th><th>批次</th><th>更新时间</th><th>操作</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
          <div class="toolbar" style="margin-top:10px">
            <span class="muted" style="font-size:12px">
              第 ${pageNum} 页 · 当前展示 ${keys.length} 条${totalEstimate !== null ? ` / 共 ${totalEstimate} 条` : ''}
            </span>
            <div class="toolbar-group">
              <button type="button" class="btn btn-secondary btn-sm" id="btn-keys-prev" ${hasPrev ? '' : 'disabled'}>上一页</button>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-keys-next" ${hasNext ? '' : 'disabled'}>下一页</button>
            </div>
          </div>
        `,
        footerHtml: `<button class="btn btn-secondary" data-modal-close>关闭</button>`,
        onMount: () => {
          const disableNavControls = () => {
            $$('[data-key-tab], #btn-toggle-reveal-all, #btn-keys-prev, #btn-keys-next').forEach((el) => {
              el.disabled = true;
            });
          };

          $$('[data-key-tab]').forEach((b) => b.addEventListener('click', () => {
            disableNavControls();
            openCardKeysModal(groupId, b.dataset.keyTab, revealAll, 0);
          }));

          $('#btn-toggle-reveal-all').addEventListener('click', () => {
            disableNavControls();
            openCardKeysModal(groupId, statusFilter, !revealAll, safeOffset);
          });

          const prevBtn = $('#btn-keys-prev');
          if (prevBtn) {
            prevBtn.addEventListener('click', () => {
              disableNavControls();
              openCardKeysModal(groupId, statusFilter, revealAll, Math.max(0, safeOffset - pageSize));
            });
          }
          const nextBtn = $('#btn-keys-next');
          if (nextBtn) {
            nextBtn.addEventListener('click', () => {
              disableNavControls();
              openCardKeysModal(groupId, statusFilter, revealAll, safeOffset + pageSize);
            });
          }

          $('#btn-cleanup-keys').addEventListener('click', async () => {
            const btn = $('#btn-cleanup-keys');
            const targetDesc = statusFilter === 'delivered'
              ? '全部已发出'
              : (statusFilter === 'voided' ? '全部已作废' : '全部已发出和已作废');
            if (!confirm(`确定删除该分组内${targetDesc}的卡密记录吗？删除后不可恢复（仍在处理中的在途订单卡密会自动跳过）。`)) return;
            const statuses = statusFilter === 'delivered'
              ? ['delivered']
              : (statusFilter === 'voided' ? ['voided'] : ['delivered', 'voided']);
            btn.disabled = true;
            try {
              const res = await api(`/api/v1/card-groups/${groupId}/keys/cleanup`, {
                method: 'POST',
                body: { statuses },
              });
              toast(`已清理 ${res.deleted} 条历史卡密`, 'success');
              await refreshCurrentView(true);
              if (seq === state.modalSeq) openCardKeysModal(groupId, statusFilter, revealAll, 0);
            } catch (e) {
              toast(`清理失败：${e.message}`, 'danger');
              btn.disabled = false;
            }
          });

          $$('[data-eye-key]').forEach((b) => b.addEventListener('click', async () => {
            const id = Number(b.dataset.eyeKey);
            const isOpen = b.dataset.open === 'true';
            const textEl = $(`[data-secret-text="${id}"]`);
            const copyBtn = $(`[data-copy-secret="${id}"]`);
            if (isOpen) {
              b.dataset.open = 'false';
              b.classList.remove('is-open');
              b.title = '查看明文';
              b.innerHTML = svgIcon('eye-off', 14);
              if (textEl) textEl.textContent = b.dataset.masked || '***';
              if (copyBtn) copyBtn.classList.add('hidden');
              return;
            }
            if (!plainCache.has(id)) {
              b.disabled = true;
              try {
                const res = await api(`/api/v1/card-keys/${id}/reveal`);
                if (seq !== state.modalSeq) return;
                plainCache.set(id, res.secret);
              } catch (e) {
                if (seq === state.modalSeq) toast(`查看明文失败：${e.message}`, 'danger');
                b.disabled = false;
                return;
              } finally {
                b.disabled = false;
              }
            }
            if (seq !== state.modalSeq) return;
            b.dataset.open = 'true';
            b.classList.add('is-open');
            b.title = '隐藏明文';
            b.innerHTML = svgIcon('eye', 14);
            if (textEl) textEl.textContent = plainCache.get(id);
            if (copyBtn) copyBtn.classList.remove('hidden');
          }));

          $$('[data-copy-secret]').forEach((b) => b.addEventListener('click', () => {
            const id = Number(b.dataset.copySecret);
            const val = plainCache.get(id);
            if (val) copyText(val, '卡密明文已复制');
          }));

          $$('[data-void-key]').forEach((b) => b.addEventListener('click', async () => {
            const id = Number(b.dataset.voidKey);
            if (!confirm(`确定作废卡密 #${id}？作废后不可恢复。`)) return;
            b.disabled = true;
            try {
              await api(`/api/v1/card-keys/${id}/void`, { method: 'POST' });
              toast('卡密已作废', 'success');
              await refreshCurrentView(true);
              if (seq === state.modalSeq) openCardKeysModal(groupId, statusFilter, revealAll, safeOffset);
            } catch (e) {
              toast(`作废失败：${e.message}`, 'danger');
              b.disabled = false;
            }
          }));

          $$('[data-del-key]').forEach((b) => b.addEventListener('click', async () => {
            const id = Number(b.dataset.delKey);
            if (!confirm(`确定彻底删除卡密 #${id}？此操作不可恢复。`)) return;
            b.disabled = true;
            try {
              await api(`/api/v1/card-keys/${id}`, { method: 'DELETE' });
              toast('卡密已删除', 'success');
              await refreshCurrentView(true);
              if (seq === state.modalSeq) openCardKeysModal(groupId, statusFilter, revealAll, safeOffset);
            } catch (e) {
              toast(`删除失败：${e.message}`, 'danger');
              b.disabled = false;
            }
          }));
        },
      });
    } catch (e) {
      if (seq === state.modalSeq) toast(`查询卡密失败：${e.message}`, 'danger');
    }
  }

  function openUpsertBindingModal(prefill = null) {
    if (!state.accounts.length) {
      return toast('请先在「账号管理」中添加闲鱼账号', 'warn');
    }
    const pfAcc = prefill && prefill.account_id ? Number(prefill.account_id) : null;
    const pfItem = prefill && prefill.item_id ? String(prefill.item_id) : '';
    const pfSku = prefill && prefill.sku_key !== undefined && prefill.sku_key !== null ? String(prefill.sku_key) : '';
    const pfAltSku = prefill && prefill.alt_sku_id ? String(prefill.alt_sku_id) : '';
    const accOpts = state.accounts.map((a) => `<option value="${a.id}" ${pfAcc === a.id ? 'selected' : ''}>${esc(a.name)} (#${a.id})</option>`).join('');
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
            <div class="field"><label>商品 ID *</label><input name="item_id" type="text" required value="${esc(pfItem)}" placeholder="输入闲鱼商品 ID" /></div>
            <div class="field">
              <label>SKU 规格或 SKU ID（留空作为该商品兜底）</label>
              <input name="sku_key" id="bind-sku-key-input" type="text" value="${esc(pfSku)}" placeholder="如 款式:15美金 或 6172085644396" />
              ${pfAltSku && pfAltSku !== pfSku
                ? `<div class="muted" style="font-size:11.5px;margin-top:4px">
                     关联键：<code class="mono">${esc(pfAltSku)}</code>
                     <button type="button" class="btn btn-ghost btn-sm sku-mini-btn" id="btn-swap-sku-key">切换填入</button>
                     （系统发货时自动同时匹配 SKU ID 与规格文本）
                   </div>`
                : ''}
            </div>
          </div>
          <div id="src-card-pool" class="field-row">
            <div class="field"><label>卡密分组 *</label><select name="card_group_id">${grpOpts || '<option value="">请先创建卡密分组</option>'}</select></div>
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
        <button class="btn btn-ghost" data-modal-close>取消</button>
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

        const swapBtn = $('#btn-swap-sku-key');
        if (swapBtn) {
          swapBtn.addEventListener('click', () => {
            const inp = $('#bind-sku-key-input');
            if (!inp) return;
            inp.value = inp.value === pfSku ? pfAltSku : pfSku;
          });
        }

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
          <div class="auto-feature-tile" style="flex:1;min-width:260px">
            <div class="auto-feature-meta">
              <div class="auto-feature-title">${esc(a.name)}</div>
              <div class="auto-feature-sub">人工接管冷却 ${a.manual_takeover_minutes} 分钟</div>
            </div>
            <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
              <label class="ios-switch-wrap">
                <span class="ios-switch-label">自动回复</span>
                <button type="button" class="ios-switch ${a.auto_reply_enabled ? 'on' : ''}" role="switch" aria-checked="${a.auto_reply_enabled}" data-ai-toggle="auto_reply_enabled" data-id="${a.id}" data-val="${a.auto_reply_enabled}"></button>
              </label>
              <label class="ios-switch-wrap">
                <span class="ios-switch-label">AI客服</span>
                <button type="button" class="ios-switch blue ${a.ai_enabled ? 'on' : ''}" role="switch" aria-checked="${a.ai_enabled}" data-ai-toggle="ai_enabled" data-id="${a.id}" data-val="${a.ai_enabled}"></button>
              </label>
            </div>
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
        : `<tr><td colspan="8" class="empty-box">暂无自动回复规则，点击「+ 新增回复规则」添加。</td></tr>`;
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
                  <button class="btn btn-primary btn-sm" data-conv-chat="${c.id}">对话 / 回复</button>
                  <button class="btn btn-secondary btn-sm" data-conv-toggle="1" data-aid="${c.account_id}" data-sid="${esc(c.session_id)}" data-disabled="${!c.auto_reply_disabled}">${c.auto_reply_disabled ? '恢复托管' : '关闭托管'}</button>
                  <button class="btn btn-ghost btn-sm" data-conv-cool="1" data-aid="${c.account_id}" data-sid="${esc(c.session_id)}">冷却 30 分钟</button>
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
          <span class="muted" style="font-size:12px">责任链：人工接管冷却 / 发货确认词 / 商品专属规则 / 关键词正则 / AI+RAG / 默认兜底</span>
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
      b.disabled = true;
      b.classList.toggle('on', next);
      try {
        await api(`/api/v1/accounts/${id}`, { method: 'PATCH', body: { [field]: next } });
        toast('账号开关已更新', 'success');
        refreshCurrentView(true);
      } catch (e) {
        b.classList.toggle('on', !next);
        toast(`更新失败：${e.message}`, 'danger');
      } finally {
        b.disabled = false;
      }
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
    $$('[data-conv-chat]').forEach((b) => b.addEventListener('click', () => {
      const conv = state.conversations.find((x) => x.id === Number(b.dataset.convChat));
      if (conv) openConversationChatModal(conv);
    }));
    $$('[data-conv-toggle]').forEach((b) => b.addEventListener('click', async () => {
      const aid = b.dataset.aid;
      const sid = b.dataset.sid;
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
      const aid = b.dataset.aid;
      const sid = b.dataset.sid;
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

  async function openConversationChatModal(conv) {
    const replySrcLabel = (src) => ({
      rule: '规则自动回复',
      ai: 'AI 智能客服',
      default: '默认兜底',
      delivery: '自动发卡',
      manual: '人工客服',
      system: '系统消息',
    })[src] || src || '回复';

    showModal({
      title: `会话记录与人工回复 · ${accountName(conv.account_id)}`,
      size: 'modal-lg',
      bodyHtml: `<div class="loading-box">正在加载会话消息记录...</div>`,
      footerHtml: `<button class="btn btn-ghost" data-modal-close>关闭</button>`,
    });

    try {
      const msgs = await api(
        `/api/v1/conversations/${conv.account_id}/${encodeURIComponent(conv.session_id)}/messages`
      );
      const inferredBuyerId = conv.buyer_id ||
        ((msgs.find((m) => m.direction === 'in' && m.sender_id) || {}).sender_id || '');
      const buyerDisplay = conv.buyer_nick || inferredBuyerId || '未知买家';

      const msgListHtml = msgs.length
        ? msgs.map((m) => {
            const isOut = m.direction === 'out';
            const badge = isOut
              ? `<span class="pill pill-info">${esc(replySrcLabel(m.reply_source))}</span>`
              : `<span class="pill pill-muted">${esc(m.sender_nick || m.sender_id || '买家')}</span>`;
            return `
              <div style="display:flex;flex-direction:column;align-items:${isOut ? 'flex-end' : 'flex-start'};margin-bottom:10px">
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px;font-size:11.5px">
                  ${badge}
                  <span class="muted">${fmtTime(m.sent_at)}</span>
                  ${m.item_id ? `<span class="muted mono">商品:${esc(m.item_id)}</span>` : ''}
                </div>
                <div style="max-width:82%;padding:9px 12px;border-radius:10px;line-height:1.5;white-space:pre-wrap;word-break:break-word;background:${isOut ? 'var(--primary-soft, var(--surface-alt))' : 'var(--surface-alt)'};border:1px solid var(--border)">${esc(m.content)}</div>
              </div>`;
          }).join('')
        : `<div class="empty-box">暂无持久化的聊天消息记录</div>`;

      showModal({
        title: `会话记录与人工回复 · ${buyerDisplay}`,
        size: 'modal-lg',
        bodyHtml: `
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;font-size:12px">
            <div>
              <span class="muted">账号：</span><strong>${esc(accountName(conv.account_id))}</strong>
              <span class="muted" style="margin-left:10px">会话 ID：</span><code class="mono">${esc(conv.session_id)}</code>
              ${inferredBuyerId ? `<span class="muted" style="margin-left:10px">买家 ID：</span><code class="mono">${esc(inferredBuyerId)}</code>` : ''}
            </div>
            <button type="button" class="btn btn-ghost btn-sm" id="btn-reload-chat">${svgIcon('refresh', 13)} 刷新消息</button>
          </div>
          <div id="conv-msg-scroll" style="max-height:360px;overflow-y:auto;padding:12px;border:1px solid var(--border);border-radius:8px;background:var(--surface);margin-bottom:12px">
            ${msgListHtml}
          </div>
          ${inferredBuyerId
            ? `<form id="conv-reply-form">
                 <div class="field" style="margin-bottom:6px">
                   <label>快捷人工回复（发送后自动激活该会话人工接管冷却，避免机器人抢答）</label>
                   <textarea name="text" rows="3" required placeholder="输入要发送给买家的人工回复内容..."></textarea>
                 </div>
               </form>`
            : `<div class="muted" style="font-size:12px">当前会话尚未记录买家 UID，暂无法直接代发消息。</div>`}
        `,
        footerHtml: `
          <button class="btn btn-ghost" data-modal-close>关闭</button>
          ${inferredBuyerId ? `<button class="btn btn-primary" id="btn-send-conv-reply">发送人工回复</button>` : ''}
        `,
        onMount: () => {
          const scroller = $('#conv-msg-scroll');
          if (scroller) scroller.scrollTop = scroller.scrollHeight;
          $('#btn-reload-chat').addEventListener('click', () => openConversationChatModal(conv));
          const sendBtn = $('#btn-send-conv-reply');
          if (sendBtn) {
            sendBtn.addEventListener('click', async () => {
              const fd = new FormData($('#conv-reply-form'));
              const text = String(fd.get('text') || '').trim();
              if (!text) return toast('请输入要发送的消息内容', 'warn');
              sendBtn.disabled = true;
              try {
                await api(`/api/v1/accounts/${conv.account_id}/messages`, {
                  method: 'POST',
                  body: {
                    session_id: conv.session_id,
                    buyer_id: inferredBuyerId,
                    text,
                  },
                });
                toast('人工回复已发送，已自动进入人工接管冷却', 'success');
                openConversationChatModal(Object.assign({}, conv, { buyer_id: inferredBuyerId }));
                refreshCurrentView(true);
              } catch (e) {
                toast(`发送失败：${e.message}`, 'danger');
                sendBtn.disabled = false;
              }
            });
          }
        },
      });
    } catch (e) {
      showModal({
        title: '加载会话消息失败',
        bodyHtml: `<div class="auth-error">${esc(e.message)}</div>`,
        footerHtml: `<button class="btn btn-secondary" data-modal-close>关闭</button>`,
      });
    }
  }

  function openRuleModal(rule) {
    const isEdit = !!rule;
    if (!isEdit && !isAdmin() && !state.accounts.length) {
      return toast('请先在「账号管理」中添加闲鱼账号', 'warn');
    }
    const accOpts = (isAdmin() ? `<option value="">全部账号（全局）</option>` : '') +
      state.accounts.map((a) => `<option value="${a.id}" ${rule && rule.account_id === a.id ? 'selected' : ''}>${esc(a.name)} (#${a.id})</option>`).join('');
    showModal({
      title: isEdit ? `编辑回复规则 #${rule.id}` : '新增自动回复规则',
      bodyHtml: `
        <form id="rule-form">
          <div class="field-row-3">
            <div class="field">
              <label>规则层级 *</label>
              <select name="layer" id="rule-layer-select">
                <option value="keyword" ${!rule || rule.layer === 'keyword' ? 'selected' : ''}>关键词 / 正则规则</option>
                <option value="item_exclusive" ${rule && rule.layer === 'item_exclusive' ? 'selected' : ''}>指定商品专属规则（更高优先）</option>
              </select>
            </div>
            ${!isEdit
              ? `<div class="field"><label>所属账号 ${isAdmin() ? '' : '*'}</label><select name="account_id">${accOpts}</select></div>`
              : `<div class="field"><label>所属账号</label><input type="text" disabled value="${esc(rule.account_id ? accountName(rule.account_id) : '全局账号')}" /></div>`}
            <div class="field">
              <label id="rule-item-label">商品 ID（专属规则必填）</label>
              <input name="item_id" id="rule-item-input" type="text" value="${esc(rule && rule.item_id ? rule.item_id : '')}" placeholder="输入商品 ID 或闲鱼链接；留空为账号级" />
            </div>
          </div>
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
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-save-rule">保存规则</button>
      `,
      onMount: () => {
        const layerSel = $('#rule-layer-select');
        const itemLbl = $('#rule-item-label');
        const syncLayerHint = () => {
          const isExcl = layerSel.value === 'item_exclusive';
          itemLbl.textContent = isExcl ? '商品 ID *（专属规则必填）' : '商品 ID（留空为账号级）';
        };
        layerSel.addEventListener('change', syncLayerHint);
        syncLayerHint();

        $('#btn-save-rule').addEventListener('click', async () => {
          const fd = new FormData($('#rule-form'));
          const layerVal = String(fd.get('layer') || 'keyword');
          const itemVal = String(fd.get('item_id') || '').trim();
          if (layerVal === 'item_exclusive' && !itemVal) {
            return toast('商品专属规则必须填写商品 ID（支持直接粘贴闲鱼商品链接）', 'warn');
          }
          try {
            if (isEdit) {
              await api(`/api/v1/rules/${rule.id}`, {
                method: 'PATCH',
                body: {
                  layer: layerVal,
                  item_id: itemVal,
                  match_type: fd.get('match_type'),
                  pattern: String(fd.get('pattern') || '').trim(),
                  reply_content: String(fd.get('reply_content') || '').trim(),
                  priority: Number(fd.get('priority') || 100),
                },
              });
              toast('规则已更新', 'success');
            } else {
              const accVal = String(fd.get('account_id') || '');
              await api('/api/v1/rules', {
                method: 'POST',
                body: {
                  account_id: accVal ? Number(accVal) : null,
                  item_id: itemVal || null,
                  layer: layerVal,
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
    if (!isAdmin() && !state.accounts.length) {
      return toast('请先在「账号管理」中添加闲鱼账号', 'warn');
    }
    const accOpts = (isAdmin() ? `<option value="">全部账号（全局）</option>` : '') +
      state.accounts.map((a) => `<option value="${a.id}">${esc(a.name)} (#${a.id})</option>`).join('');
    showModal({
      title: '新增轻量 RAG 知识片段',
      bodyHtml: `
        <form id="kn-form">
          <div class="field-row">
            <div class="field"><label>所属账号 ${isAdmin() ? '' : '*'}</label><select name="account_id">${accOpts}</select></div>
            <div class="field"><label>商品 ID（留空为账号级）</label><input name="item_id" type="text" placeholder="选填" /></div>
          </div>
          <div class="field-row">
            <div class="field"><label>标题 *</label><input name="title" type="text" required placeholder="如：卡密有效期与激活方式" /></div>
            <div class="field"><label>召回关键词（逗号分隔）</label><input name="keywords" type="text" placeholder="有效期,激活,过期,多久" /></div>
          </div>
          <div class="field"><label>知识正文 *</label><textarea name="content" required placeholder="输入供 AI 参考的准确说明"></textarea></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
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
  // VIEW 5: 订单与发货记录（含自动好评与求小红花审计 + 移动端 Apple 卡片）
  // ==========================================================================
  function renderOrders() {
    const accOpts = `<option value="">全部账号</option>` +
      state.accounts.map((a) => `<option value="${a.id}" ${String(a.id) === String(state.orderAccountId) ? 'selected' : ''}>${esc(a.name)}</option>`).join('');

    const isPostActions = state.orderFilter === 'post_actions';
    const retryableStatuses = new Set(['manual_intervention_required', 'delivery_failed', 'retry_pending', 'paid', 'key_allocated', 'message_sent']);

    let bodyHtml = '';
    if (isPostActions) {
      const paRows = state.postActions.length
        ? state.postActions.map((p) => {
            const actPill = p.action === 'auto_rate'
              ? '<span class="pill pill-info">自动好评</span>'
              : '<span class="pill pill-pink">求小红花</span>';
            return `
              <tr>
                <td>${actPill}</td>
                <td class="mono"><strong>${esc(p.order_id)}</strong></td>
                <td>${esc(accountName(p.account_id))}</td>
                <td>${statusPill(p.status)}</td>
                <td style="max-width:260px">${esc(p.detail || '-')}</td>
                <td class="num">${p.attempts}</td>
                <td class="muted" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(p.last_error || '')}">${esc(p.last_error || '-')}</td>
                <td class="muted">${fmtTime(p.completed_at || p.updated_at)}</td>
              </tr>`;
          }).join('')
        : `<tr><td colspan="8" class="empty-box">暂无自动好评或求小红花执行记录</td></tr>`;

      const paMobileCards = state.postActions.length
        ? state.postActions.map((p) => {
            const actPill = p.action === 'auto_rate'
              ? '<span class="pill pill-info">自动好评</span>'
              : '<span class="pill pill-pink">求小红花</span>';
            return `
              <article class="apple-entity-card">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
                  <div style="display:flex;align-items:center;gap:6px">${actPill}${statusPill(p.status)}</div>
                  <span class="muted" style="font-size:11.5px">${fmtTime(p.completed_at || p.updated_at)}</span>
                </div>
                <div style="margin-top:8px">
                  <div class="mono" style="font-size:13px;font-weight:650">订单 ${esc(p.order_id)}</div>
                  <div class="muted" style="font-size:12px;margin-top:2px">${esc(accountName(p.account_id))} · 尝试 ${p.attempts} 次</div>
                </div>
                ${p.detail ? `<div style="margin-top:8px;padding:8px 10px;border-radius:10px;background:var(--surface-alt);font-size:12.5px">${esc(p.detail)}</div>` : ''}
                ${p.last_error ? `<div class="auth-error" style="margin:8px 0 0">${esc(p.last_error)}</div>` : ''}
              </article>`;
          }).join('')
        : `<div class="card"><div class="empty-box">暂无自动好评或求小红花执行记录</div></div>`;

      bodyHtml = `
        <section class="card desktop-table-only">
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>动作类型</th><th>订单号</th><th>账号</th><th>状态</th><th>内容 / 详情</th><th>尝试</th><th>错误信息</th><th>时间</th></tr>
              </thead>
              <tbody>${paRows}</tbody>
            </table>
          </div>
        </section>
        <div class="mobile-cards-only">${paMobileCards}</div>
      `;
    } else {
      const renderPostBadges = (o) => {
        const list = [];
        if (o.buyer_rated_at) list.push(`<span class="pill pill-muted" title="买家评论时间：${esc(fmtTime(o.buyer_rated_at))}">买家已评</span>`);
        if (o.seller_rated_at) list.push(`<span class="pill pill-info" title="好评时间：${esc(fmtTime(o.seller_rated_at))}">已好评</span>`);
        if (o.red_flower_sent_at) list.push(`<span class="pill pill-pink" title="发送时间：${esc(fmtTime(o.red_flower_sent_at))}">已求小红花</span>`);
        return list.length ? `<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px">${list.join('')}</div>` : '';
      };

      const rows = state.orders.length
        ? state.orders.map((o) => `
            <tr>
              <td class="mono">
                <strong>${esc(o.order_id)}</strong>
                ${o.buyer_nick ? `<div class="muted" style="font-size:11.5px;font-family:var(--sans)">买家：${esc(o.buyer_nick)}</div>` : ''}
              </td>
              <td>${esc(accountName(o.account_id))}</td>
              <td>
                <div class="mono" style="font-size:12px">${esc(o.item_id || '-')}</div>
                ${o.sku_name ? `<div class="muted" style="font-size:11.5px">SKU: ${esc(o.sku_name)}</div>` : ''}
              </td>
              <td class="num">${o.quantity} 件 / ${o.key_count} 码</td>
              <td>${esc(sourceLabel(o.source_type))}</td>
              <td>${statusPill(o.status)}${renderPostBadges(o)}</td>
              <td class="num">${o.retry_count}/${o.max_retries}</td>
              <td class="muted" style="max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(o.last_error || '')}">${esc(o.last_error || '-')}</td>
              <td class="muted">${fmtTime(o.updated_at)}</td>
              <td class="actions-cell">
                <button class="btn btn-secondary btn-sm" data-order-detail="${esc(o.order_id)}">审计</button>
                ${retryableStatuses.has(o.status) ? `<button class="btn btn-primary btn-sm" data-order-retry="${esc(o.order_id)}">补发</button>` : ''}
                ${!o.seller_rated_at ? `<button class="btn btn-soft-primary btn-sm" data-order-rate="${esc(o.order_id)}">好评</button>` : ''}
                ${!o.red_flower_sent_at ? `<button class="btn btn-soft-pink btn-sm" data-order-flower="${esc(o.order_id)}" data-aid="${o.account_id}">求小红花</button>` : ''}
              </td>
            </tr>`).join('')
        : `<tr><td colspan="10" class="empty-box">暂无符合条件的发货订单记录</td></tr>`;

      const mobileCards = state.orders.length
        ? state.orders.map((o) => `
            <article class="apple-entity-card">
              <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
                <div style="min-width:0">
                  <div class="mono" style="font-size:13px;font-weight:650;word-break:break-all">${esc(o.order_id)}</div>
                  <div class="muted" style="font-size:12px;margin-top:2px">${esc(accountName(o.account_id))}${o.buyer_nick ? ` · ${esc(o.buyer_nick)}` : ''}</div>
                </div>
                ${statusPill(o.status)}
              </div>
              ${renderPostBadges(o)}
              <div style="margin-top:8px;display:flex;gap:10px;flex-wrap:wrap;font-size:12px" class="muted">
                <span class="mono">商品 ${esc(o.item_id || '-')}</span>
                ${o.sku_name ? `<span>SKU: ${esc(o.sku_name)}</span>` : ''}
                <span>${o.quantity} 件 / ${o.key_count} 码</span>
                <span>${esc(sourceLabel(o.source_type))}</span>
                <span>${fmtTime(o.updated_at)}</span>
              </div>
              ${o.last_error ? `<div class="auth-error" style="margin:8px 0 0">${esc(o.last_error)}</div>` : ''}
              <div class="entity-footer" style="margin-top:10px;padding-top:10px">
                <div class="actions-cell" style="width:100%">
                  <button class="btn btn-secondary btn-sm" data-order-detail="${esc(o.order_id)}">审计</button>
                  ${retryableStatuses.has(o.status) ? `<button class="btn btn-primary btn-sm" data-order-retry="${esc(o.order_id)}">手动补发</button>` : ''}
                  ${!o.seller_rated_at ? `<button class="btn btn-soft-primary btn-sm" data-order-rate="${esc(o.order_id)}">好评</button>` : ''}
                  ${!o.red_flower_sent_at ? `<button class="btn btn-soft-pink btn-sm" data-order-flower="${esc(o.order_id)}" data-aid="${o.account_id}">求小红花</button>` : ''}
                </div>
              </div>
            </article>`).join('')
        : `<div class="card"><div class="empty-box">暂无符合条件的发货订单记录</div></div>`;

      bodyHtml = `
        <section class="card desktop-table-only">
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>订单号 / 买家</th><th>账号</th><th>商品 / SKU</th><th>数量</th><th>发货源</th><th>状态 / 售后</th><th>重试</th><th>最近错误</th><th>更新时间</th><th>操作</th></tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </section>
        <div class="mobile-cards-only">${mobileCards}</div>
      `;
    }

    $('#content').innerHTML = `
      <div class="toolbar">
        <div class="toolbar-group">
          <div class="tabs">
            ${[
              ['all', '全部订单'],
              ['attention', '异常待处理'],
              ['manual_intervention_required', '需人工介入'],
              ['awaiting_confirmation', '待买家确认'],
              ['completed', '已完成'],
              ['post_actions', '好评与小红花'],
            ].map(([v, lbl]) => `<button class="tab-btn ${state.orderFilter === v ? 'active' : ''}" data-ofilter="${v}">${lbl}</button>`).join('')}
          </div>
          <select id="order-acc-filter" style="width:auto">${accOpts}</select>
        </div>
        <div class="toolbar-group">
          ${(isAdmin() || state.desktopMode) ? `<button class="btn btn-secondary" id="btn-run-reconcile">${svgIcon('refresh', 13)} 手动补偿扫描</button>` : ''}
        </div>
      </div>

      ${bodyHtml}
    `;

    $$('[data-ofilter]').forEach((b) => b.addEventListener('click', () => {
      state.orderFilter = b.dataset.ofilter;
      refreshCurrentView();
    }));
    $('#order-acc-filter').addEventListener('change', (e) => {
      state.orderAccountId = e.target.value;
      refreshCurrentView();
    });
    const recBtn = $('#btn-run-reconcile');
    if (recBtn) recBtn.addEventListener('click', triggerReconcile);
    bindOrderRetryButtons();
    $$('[data-order-detail]').forEach((b) => b.addEventListener('click', () => openOrderDetailModal(b.dataset.orderDetail)));
    $$('[data-order-rate]').forEach((b) => b.addEventListener('click', () => {
      const ord = state.orders.find((x) => x.order_id === b.dataset.orderRate);
      if (ord) openManualRateModal(ord);
    }));
    $$('[data-order-flower]').forEach((b) => b.addEventListener('click', async () => {
      const oid = b.dataset.orderFlower;
      const aid = Number(b.dataset.aid);
      b.disabled = true;
      try {
        await api(`/api/v1/orders/${encodeURIComponent(oid)}/red-flower`, {
          method: 'POST',
          body: { account_id: aid },
        });
        toast(`订单 ${oid} 已发送求小红花`, 'success');
        refreshCurrentView(true);
      } catch (e) {
        toast(`求小红花失败：${e.message}`, 'danger');
        b.disabled = false;
      }
    }));
  }

  function openManualRateModal(order) {
    const acc = state.accounts.find((a) => a.id === order.account_id);
    const defaultText = (acc && acc.auto_rate_content) || DEFAULT_AUTO_RATE_TEXT;
    showModal({
      title: `给买家好评 · ${order.order_id}`,
      size: 'modal-sm',
      bodyHtml: `
        <form id="manual-rate-form">
          <p class="help-text">将为订单 <code class="mono">${esc(order.order_id)}</code> 提交五星好评（账号：${esc(accountName(order.account_id))}）。</p>
          <div class="field" style="margin-bottom:0">
            <label>好评文案 *</label>
            <textarea name="content" id="manual-rate-content" rows="3" maxlength="500" required>${esc(defaultText)}</textarea>
            <div class="preset-row">
              ${RATE_TEXT_PRESETS.map((p, idx) => `<button type="button" class="preset-chip" data-mrate-preset="${idx}">${esc(p.label)}</button>`).join('')}
            </div>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-submit-manual-rate">提交好评</button>
      `,
      onMount: () => {
        $$('[data-mrate-preset]').forEach((b) => b.addEventListener('click', () => {
          const p = RATE_TEXT_PRESETS[Number(b.dataset.mratePreset)];
          if (p) $('#manual-rate-content').value = p.text;
        }));
        $('#btn-submit-manual-rate').addEventListener('click', async () => {
          const btn = $('#btn-submit-manual-rate');
          const content = String($('#manual-rate-content').value || '').trim();
          if (!content) return toast('请输入好评文案', 'warn');
          btn.disabled = true;
          try {
            await api(`/api/v1/orders/${encodeURIComponent(order.order_id)}/rate`, {
              method: 'POST',
              body: { account_id: order.account_id, content },
            });
            toast(`订单 ${order.order_id} 已成功好评`, 'success');
            closeModal();
            refreshCurrentView(true);
          } catch (e) {
            toast(`好评失败：${e.message}`, 'danger');
            btn.disabled = false;
          }
        });
      },
    });
  }

  async function openOrderDetailModal(orderId) {
    try {
      const data = await api(`/api/v1/orders/${encodeURIComponent(orderId)}`);
      const r = data.record;
      const summary = state.orders.find((o) => o.order_id === orderId) || {};
      const buyerRatedAt = r.buyer_rated_at ?? summary.buyer_rated_at ?? null;
      const sellerRatedAt = r.seller_rated_at ?? summary.seller_rated_at ?? null;
      const redFlowerSentAt = r.red_flower_sent_at ?? summary.red_flower_sent_at ?? null;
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
          <div class="item-meta-grid" style="margin-bottom:14px">
            <div><span class="muted">当前状态：</span>${statusPill(r.status)}</div>
            <div><span class="muted">买家：</span>${esc(r.buyer_nick || r.buyer_id || '-')}</div>
            <div><span class="muted">会话 ID：</span><span class="mono">${esc(r.session_id || '-')}</span></div>
            <div><span class="muted">已绑定卡密数：</span><strong>${r.key_count}</strong></div>
            <div><span class="muted">锁卡时间：</span>${fmtTime(r.keys_allocated_at)}</div>
            <div><span class="muted">发送时间：</span>${fmtTime(r.message_sent_at)}</div>
            <div><span class="muted">买家评论：</span>${fmtTime(buyerRatedAt)}</div>
            <div><span class="muted">卖家好评：</span>${sellerRatedAt ? `<span class="text-success">${fmtTime(sellerRatedAt)}</span>` : '-'}</div>
            <div><span class="muted">求小红花：</span>${redFlowerSentAt ? `<span style="color:var(--pink)">${fmtTime(redFlowerSentAt)}</span>` : '-'}</div>
          </div>
          ${r.last_error ? `<div class="auth-error" style="margin-bottom:12px">最近错误：${esc(r.last_error)}</div>` : ''}
          <h4 style="margin:0 0 8px">发货动作审计日志（delivery_attempts）</h4>
          <div class="table-wrap" style="border:1px solid var(--border);border-radius:12px">
            <table>
              <thead><tr><th>次序</th><th>动作</th><th>结果</th><th>错误信息</th><th>时间</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        `,
        footerHtml: `
          ${sellerRatedAt
            ? `<button class="btn btn-secondary" disabled>已好评</button>`
            : `<button class="btn btn-soft-primary" id="btn-detail-rate">立即好评</button>`}
          ${redFlowerSentAt
            ? `<button class="btn btn-secondary" disabled>已求小红花</button>`
            : `<button class="btn btn-soft-pink" id="btn-detail-flower">求小红花</button>`}
          <button class="btn btn-secondary" data-modal-close>关闭</button>
        `,
        onMount: () => {
          const rateBtn = $('#btn-detail-rate');
          if (rateBtn) {
            rateBtn.addEventListener('click', () => {
              openManualRateModal({ order_id: r.order_id, account_id: r.account_id });
            });
          }
          const flowerBtn = $('#btn-detail-flower');
          if (flowerBtn) {
            flowerBtn.addEventListener('click', async () => {
              flowerBtn.disabled = true;
              try {
                await api(`/api/v1/orders/${encodeURIComponent(r.order_id)}/red-flower`, {
                  method: 'POST',
                  body: { account_id: r.account_id },
                });
                toast(`订单 ${r.order_id} 已发送求小红花`, 'success');
                closeModal();
                refreshCurrentView(true);
              } catch (e) {
                toast(`求小红花失败：${e.message}`, 'danger');
                flowerBtn.disabled = false;
              }
            });
          }
        },
      });
    } catch (e) { toast(`获取订单详情失败：${e.message}`, 'danger'); }
  }

  // ==========================================================================
  // VIEW 6: 用户管理（管理员专属）
  // ==========================================================================
  function renderUsers() {
    const users = state.adminUsers || [];
    const totalCnt = users.length;
    const activeCnt = users.filter((u) => u.status === 'active').length;
    const disabledCnt = users.filter((u) => u.status !== 'active').length;
    const adminCnt = users.filter((u) => u.role === 'admin').length;

    $('#content').innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">总用户数</div>
          <div class="kpi-value num">${totalCnt}</div>
          <div class="kpi-sub">全部已注册与创建账号</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">活跃用户</div>
          <div class="kpi-value num text-success">${activeCnt}</div>
          <div class="kpi-sub">允许正常登录使用</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">已禁用用户</div>
          <div class="kpi-value num ${disabledCnt > 0 ? 'text-danger' : ''}">${disabledCnt}</div>
          <div class="kpi-sub">禁用后会话立即失效</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">管理员人数</div>
          <div class="kpi-value num">${adminCnt}</div>
          <div class="kpi-sub">唯一拥有邀请码发放权限</div>
        </div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <input id="user-search-input" type="text" value="${esc(state.userSearch)}" placeholder="搜索用户名、昵称、邮箱或邀请码..." style="width:280px" />
        </div>
        <div class="toolbar-group">
          <button class="btn btn-secondary" data-jump-invites="1">管理邀请码</button>
          <button class="btn btn-primary" id="btn-admin-new-user">+ 新增用户</button>
        </div>
      </div>

      <section class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>用户信息</th><th>角色</th><th>状态</th><th>托管闲鱼号</th><th>注册来源 / 邀请码</th><th>活跃时间</th><th>操作</th></tr>
            </thead>
            <tbody id="users-tbody"></tbody>
          </table>
        </div>
      </section>
    `;

    const renderUserRows = () => {
      const q = state.userSearch.trim().toLowerCase();
      const filtered = q
        ? users.filter((u) =>
            u.username.toLowerCase().includes(q) ||
            (u.display_name || '').toLowerCase().includes(q) ||
            (u.email || '').toLowerCase().includes(q) ||
            (u.invite_code_used || '').toLowerCase().includes(q)
          )
        : users;

      const tbody = $('#users-tbody');
      if (!tbody) return;
      tbody.innerHTML = filtered.length
        ? filtered.map((u) => {
            const isSelf = state.user && u.id === state.user.id;
            return `
              <tr>
                <td class="mono">#${u.id}</td>
                <td>
                  <div><strong>${esc(u.display_name || u.username)}</strong> ${isSelf ? '<span class="pill pill-info">当前登录</span>' : ''}</div>
                  <div class="muted mono" style="font-size:11.5px">@${esc(u.username)}${u.email ? ` · ${esc(u.email)}` : ''}</div>
                </td>
                <td><span class="pill ${u.role === 'admin' ? 'pill-info' : 'pill-muted'}">${u.role === 'admin' ? '管理员' : '普通用户'}</span></td>
                <td>${statusPill(u.status)}</td>
                <td class="num">${u.account_count}</td>
                <td>
                  ${u.invite_code_used ? `<span class="mono">${esc(u.invite_code_used)}</span>` : '<span class="muted">管理员直建 / 初始</span>'}
                  ${u.invited_by_username ? `<div class="muted" style="font-size:11px">邀请人：@${esc(u.invited_by_username)}</div>` : ''}
                </td>
                <td class="muted">
                  <div>最近：${fmtTime(u.last_login_at)}</div>
                  <div style="font-size:11px">注册：${fmtTime(u.created_at)}</div>
                </td>
                <td class="actions-cell">
                  ${!isSelf ? `
                    <button class="btn btn-secondary btn-sm" data-u-status="${u.id}" data-next="${u.status === 'active' ? 'disabled' : 'active'}">
                      ${u.status === 'active' ? '禁用' : '启用'}
                    </button>
                    <button class="btn btn-secondary btn-sm" data-u-role="${u.id}" data-next="${u.role === 'admin' ? 'user' : 'admin'}">
                      ${u.role === 'admin' ? '降为用户' : '设为管理'}
                    </button>
                  ` : ''}
                  <button class="btn btn-secondary btn-sm" data-u-reset="${u.id}" data-uname="${esc(u.username)}">重设密码</button>
                  ${!isSelf ? `<button class="btn btn-ghost btn-sm text-danger" data-u-del="${u.id}" data-uname="${esc(u.username)}">删除</button>` : ''}
                </td>
              </tr>`;
          }).join('')
        : `<tr><td colspan="8" class="empty-box">未找到匹配用户</td></tr>`;

      $$('[data-u-status]', tbody).forEach((b) => b.addEventListener('click', async () => {
        const id = Number(b.dataset.uStatus);
        const next = b.dataset.next;
        if (next === 'disabled' && !confirm(`确定禁用用户 #${id}？禁用后其当前登录态将立即被踢下线。`)) return;
        try {
          await api(`/api/v1/admin/users/${id}`, { method: 'PATCH', body: { status: next } });
          toast(next === 'active' ? '用户已启用' : '用户已禁用并踢下线', 'success');
          refreshCurrentView();
        } catch (e) { toast(`操作失败：${e.message}`, 'danger'); }
      }));

      $$('[data-u-role]', tbody).forEach((b) => b.addEventListener('click', async () => {
        const id = Number(b.dataset.uRole);
        const next = b.dataset.next;
        if (!confirm(`确定将用户 #${id} 的角色修改为「${next === 'admin' ? '管理员' : '普通用户'}」吗？`)) return;
        try {
          await api(`/api/v1/admin/users/${id}`, { method: 'PATCH', body: { role: next } });
          toast('角色已更新', 'success');
          refreshCurrentView();
        } catch (e) { toast(`操作失败：${e.message}`, 'danger'); }
      }));

      $$('[data-u-reset]', tbody).forEach((b) => b.addEventListener('click', () => {
        openResetPasswordModal(Number(b.dataset.uReset), b.dataset.uname);
      }));

      $$('[data-u-del]', tbody).forEach((b) => b.addEventListener('click', async () => {
        const id = Number(b.dataset.uDel);
        if (!confirm(`确定彻底删除用户 @${b.dataset.uname} (#${id}) 吗？此操作不可恢复。`)) return;
        try {
          await api(`/api/v1/admin/users/${id}`, { method: 'DELETE' });
          toast('用户已删除', 'success');
          refreshCurrentView();
        } catch (e) { toast(`删除失败：${e.message}`, 'danger'); }
      }));
    };

    renderUserRows();
    $('#user-search-input').addEventListener('input', (e) => {
      state.userSearch = e.target.value;
      renderUserRows();
    });
    $('[data-jump-invites]').addEventListener('click', () => setView('invites'));
    $('#btn-admin-new-user').addEventListener('click', openAdminCreateUserModal);
  }

  function openAdminCreateUserModal() {
    showModal({
      title: '管理员直接新增用户',
      size: 'modal-sm',
      bodyHtml: `
        <form id="admin-user-form">
          <div class="field"><label>用户名 *</label><input name="username" type="text" required placeholder="3-32位字母/数字/_/-" /></div>
          <div class="field"><label>初始密码 *</label><input name="password" type="password" required placeholder="至少 8 位字符" /></div>
          <div class="field"><label>显示昵称</label><input name="display_name" type="text" placeholder="选填" /></div>
          <div class="field"><label>邮箱</label><input name="email" type="text" placeholder="选填" /></div>
          <div class="field">
            <label>角色</label>
            <select name="role">
              <option value="user">普通用户（仅管理自身闲鱼账号与卡密）</option>
              <option value="admin">管理员（全平台管理 + 邀请码与用户管理）</option>
            </select>
          </div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-submit-new-user">创建用户</button>
      `,
      onMount: () => {
        $('#btn-submit-new-user').addEventListener('click', async () => {
          const fd = new FormData($('#admin-user-form'));
          try {
            await api('/api/v1/admin/users', {
              method: 'POST',
              body: {
                username: String(fd.get('username') || '').trim(),
                password: String(fd.get('password') || ''),
                display_name: String(fd.get('display_name') || '').trim() || null,
                email: String(fd.get('email') || '').trim() || null,
                role: fd.get('role'),
              },
            });
            toast('用户创建成功', 'success');
            closeModal();
            refreshCurrentView();
          } catch (e) { toast(`创建失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  function openResetPasswordModal(userId, username) {
    showModal({
      title: `重置用户密码 · @${username}`,
      size: 'modal-sm',
      bodyHtml: `
        <form id="reset-pw-form">
          <p class="help-text">重置后该用户所有已登录会话将立即失效，需使用新密码重新登录。</p>
          <div class="field"><label>新密码（至少 8 位）*</label><input name="new_password" type="password" required placeholder="输入新密码" /></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-do-reset-pw">确认重置</button>
      `,
      onMount: () => {
        $('#btn-do-reset-pw').addEventListener('click', async () => {
          const pw = String(new FormData($('#reset-pw-form')).get('new_password') || '');
          try {
            await api(`/api/v1/admin/users/${userId}/reset-password`, {
              method: 'POST',
              body: { new_password: pw },
            });
            toast(`已重置 @${username} 的密码`, 'success');
            closeModal();
          } catch (e) { toast(`重置失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  // ==========================================================================
  // VIEW 7: 邀请码管理（管理员专属）
  // ==========================================================================
  function renderInvites() {
    const invites = state.adminInvites || [];
    const filtered = state.inviteFilter === 'all'
      ? invites
      : invites.filter((i) => i.status === state.inviteFilter);

    const activeCnt = invites.filter((i) => i.status === 'active').length;
    const totalUsed = invites.reduce((acc, i) => acc + (i.used_count || 0), 0);
    const revokedCnt = invites.filter((i) => i.status === 'revoked' || i.status === 'expired').length;

    const rows = filtered.length
      ? filtered.map((ic) => {
          const inviteUrl = `${location.origin}/?invite=${encodeURIComponent(ic.code)}`;
          const redList = (ic.redemptions || []).length
            ? ic.redemptions.map((r) => `<span class="pill pill-muted">@${esc(r.username)}</span>`).join(' ')
            : `<span class="muted">尚未使用</span>`;
          return `
            <tr>
              <td>
                <div class="invite-code-chip">${esc(ic.code)}</div>
                <div style="margin-top:4px;display:flex;gap:6px">
                  <button class="btn btn-ghost btn-sm" data-copy-code="${esc(ic.code)}" style="padding:2px 6px">复制邀请码</button>
                  <button class="btn btn-ghost btn-sm" data-copy-link="${esc(inviteUrl)}" style="padding:2px 6px">复制注册链接</button>
                </div>
              </td>
              <td>${statusPill(ic.status)}</td>
              <td class="num"><strong>${ic.used_count}</strong> / ${ic.max_uses}</td>
              <td>${esc(ic.note || '-')}</td>
              <td class="muted">${ic.expires_at ? fmtTime(ic.expires_at) : '永不过期'}</td>
              <td class="muted">@${esc(ic.created_by_username)}<div style="font-size:11px">${fmtTime(ic.created_at)}</div></td>
              <td>${redList}</td>
              <td class="actions-cell">
                ${ic.status === 'active' ? `<button class="btn btn-warn btn-sm" data-inv-revoke="${ic.id}">作废</button>` : ''}
                <button class="btn btn-ghost btn-sm text-danger" data-inv-del="${ic.id}">删除</button>
              </td>
            </tr>`;
        }).join('')
      : `<tr><td colspan="8" class="empty-box">暂无邀请码，点击右上角「+ 生成邀请码」发放给新用户。</td></tr>`;

    $('#content').innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">全部邀请码</div>
          <div class="kpi-value num">${invites.length}</div>
          <div class="kpi-sub">仅管理员可创建与分发</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">当前有效可用</div>
          <div class="kpi-value num text-success">${activeCnt}</div>
          <div class="kpi-sub">可直接用于新用户注册</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">累计核销人数</div>
          <div class="kpi-value num">${totalUsed}</div>
          <div class="kpi-sub">已通过邀请码注册的用户</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">已作废 / 已过期</div>
          <div class="kpi-value num muted">${revokedCnt}</div>
          <div class="kpi-sub">失效邀请码无法注册</div>
        </div>
      </div>

      <div class="toolbar">
        <div class="tabs">
          ${[['all', '全部'], ['active', '可用'], ['exhausted', '已用尽'], ['expired', '已过期'], ['revoked', '已作废']]
            .map(([v, lbl]) => `<button class="tab-btn ${state.inviteFilter === v ? 'active' : ''}" data-ifilter="${v}">${lbl}</button>`).join('')}
        </div>
        <div class="toolbar-group">
          <button class="btn btn-primary" id="btn-gen-invites">+ 生成邀请码</button>
        </div>
      </div>

      <section class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>邀请码与快捷链接</th><th>状态</th><th>使用进度</th><th>备注</th><th>过期时间</th><th>创建人</th><th>使用记录</th><th>操作</th></tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
    `;

    $$('[data-ifilter]').forEach((b) => b.addEventListener('click', () => {
      state.inviteFilter = b.dataset.ifilter;
      renderInvites();
    }));
    $('#btn-gen-invites').addEventListener('click', openGenerateInvitesModal);
    $$('[data-copy-code]').forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copyCode, '邀请码已复制')));
    $$('[data-copy-link]').forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copyLink, '专属注册链接已复制')));
    $$('[data-inv-revoke]').forEach((b) => b.addEventListener('click', async () => {
      if (!confirm('确定立即作废该邀请码？作废后无法继续注册。')) return;
      try {
        await api(`/api/v1/admin/invites/${b.dataset.invRevoke}/revoke`, { method: 'POST' });
        toast('邀请码已作废', 'success');
        refreshCurrentView();
      } catch (e) { toast(`作废失败：${e.message}`, 'danger'); }
    }));
    $$('[data-inv-del]').forEach((b) => b.addEventListener('click', async () => {
      if (!confirm('确定删除该邀请码记录？')) return;
      try {
        await api(`/api/v1/admin/invites/${b.dataset.invDel}`, { method: 'DELETE' });
        toast('邀请码已删除', 'success');
        refreshCurrentView();
      } catch (e) { toast(`删除失败：${e.message}`, 'danger'); }
    }));
  }

  function openGenerateInvitesModal() {
    showModal({
      title: '生成注册邀请码（管理员专属）',
      size: 'modal-sm',
      bodyHtml: `
        <form id="gen-invite-form">
          <div class="field-row">
            <div class="field"><label>生成数量（1-50）</label><input name="count" type="number" min="1" max="50" value="1" /></div>
            <div class="field"><label>单码可用次数（1-100）</label><input name="max_uses" type="number" min="1" max="100" value="1" /></div>
          </div>
          <div class="field"><label>有效天数（留空表示永不过期）</label><input name="expires_in_days" type="number" min="1" max="3650" placeholder="如：7（7天后过期）" /></div>
          <div class="field"><label>用途备注（选填）</label><input name="note" type="text" placeholder="如：发给运营同事张三" /></div>
          <div id="gen-invite-result" class="hidden" style="margin-top:10px"></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>关闭</button>
        <button class="btn btn-primary" id="btn-do-gen-invites">立即生成</button>
      `,
      onMount: () => {
        $('#btn-do-gen-invites').addEventListener('click', async () => {
          const fd = new FormData($('#gen-invite-form'));
          const expRaw = String(fd.get('expires_in_days') || '').trim();
          try {
            const res = await api('/api/v1/admin/invites', {
              method: 'POST',
              body: {
                count: Number(fd.get('count') || 1),
                max_uses: Number(fd.get('max_uses') || 1),
                expires_in_days: expRaw ? Number(expRaw) : null,
                note: String(fd.get('note') || '').trim() || null,
              },
            });
            const codes = (res.invites || []).map((x) => x.code);
            const box = $('#gen-invite-result');
            box.innerHTML = `
              <div style="padding:10px;border-radius:8px;background:var(--success-soft);border:1px solid rgba(5,150,105,0.3)">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
                  <strong class="text-success">已生成 ${codes.length} 个邀请码</strong>
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-all-codes">一键复制全部</button>
                </div>
                <pre class="mono" style="margin:0;white-space:pre-wrap;font-size:12.5px">${esc(codes.join('\n'))}</pre>
              </div>
            `;
            box.classList.remove('hidden');
            $('#btn-copy-all-codes').addEventListener('click', () => copyText(codes.join('\n'), '全部新邀请码已复制'));
            toast(`已生成 ${codes.length} 个邀请码`, 'success');
            refreshCurrentView(true);
          } catch (e) { toast(`生成失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  // --------------------------------------------------------------------------
  // Desktop Local Mode: Environment Detection & One-Click Installer Modal
  // --------------------------------------------------------------------------
  async function openDesktopEnvModal(autoInstallTarget = null) {
    stopDesktopInstallPoll();
    const mySeq = ++state.modalSeq;

    showModal({
      title: '本地运行环境检测与一键安装',
      size: 'modal-lg',
      bodyHtml: `<div class="loading-box">正在检测本机运行环境、WebView2 桌面内核、Python 与扫码组件...</div>`,
      footerHtml: `<button class="btn btn-secondary" data-modal-close>关闭</button>`,
    });

    let activeTask = null;

    const categoryBadge = (cat) => {
      if (cat === 'required') return '<span class="pill pill-info">核心必备</span>';
      if (cat === 'recommended') return '<span class="pill pill-muted">推荐工具</span>';
      return '<span class="pill pill-muted">可选增强</span>';
    };

    const toolStatusBadge = (st) => {
      if (st === 'ready') return '<span class="pill pill-success">已就绪</span>';
      if (st === 'warning') return '<span class="pill pill-warn">待处理</span>';
      return '<span class="pill pill-danger">未安装</span>';
    };

    const renderEnvModal = (envData, task) => {
      if (mySeq !== state.modalSeq) return;
      const env = envData.env;
      state.desktopEnv = env;
      state.sidecarEnabled = !!env.qr_ready;
      updateDesktopEnvButton();

      const hasMissingCore = (env.tools || []).some(
        (t) => t.category !== 'optional' && t.can_install
      );
      const isBusy = !!(task && task.status === 'running');

      const rowsHtml = (env.tools || []).map((t) => {
        const installTarget = t.id === 'sidecar_deps' && t.status === 'warning' ? 'start_sidecar' : t.id;
        const btnLabel = t.id === 'sidecar_deps' && t.status === 'warning' ? '一键启动服务' : '一键下载安装';
        return `
          <div class="env-tool-row">
            <div class="env-tool-main">
              <div class="env-tool-head">
                <span class="env-tool-name">${esc(t.name)}</span>
                ${toolStatusBadge(t.status)}
                ${categoryBadge(t.category)}
                ${t.version ? `<span class="mono muted" style="font-size:11.5px">${esc(t.version)}</span>` : ''}
              </div>
              <div class="env-tool-desc">${esc(t.detail)}</div>
              ${t.path ? `<div class="env-tool-path mono">${esc(t.path)}</div>` : ''}
            </div>
            <div class="env-tool-actions">
              ${t.can_install ? `<button type="button" class="btn btn-primary btn-sm" data-env-install="${esc(installTarget)}" ${isBusy ? 'disabled' : ''}>${svgIcon('download', 13)} ${btnLabel}</button>` : ''}
              ${t.manual_url && t.status !== 'ready' ? `<a class="btn btn-ghost btn-sm" href="${esc(t.manual_url)}" target="_blank" rel="noopener noreferrer">${svgIcon('external', 12)} 官网下载</a>` : ''}
            </div>
          </div>
        `;
      }).join('');

      const progressHtml = task ? `
        <div class="env-progress-box">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
            <strong>安装进度：${esc(task.message || '执行中...')}</strong>
            <span class="pill ${task.status === 'succeeded' ? 'pill-success' : task.status === 'failed' ? 'pill-danger' : 'pill-info'}">
              ${task.status === 'succeeded' ? '已完成 100%' : task.status === 'failed' ? '安装失败' : `${task.progress || 0}%`}
            </span>
          </div>
          <div class="env-progress-bar-track">
            <div class="env-progress-bar-fill ${task.status === 'succeeded' ? 'ok' : task.status === 'failed' ? 'err' : ''}" style="width:${task.progress || 0}%"></div>
          </div>
          <div class="env-log-box" id="env-log-box">${esc((task.logs || []).join('\n'))}</div>
        </div>
      ` : '';

      $('#modal-body').innerHTML = `
        <div class="desktop-env-summary">
          <div>
            <div style="font-weight:600;font-size:13px">本机数据目录（数据 100% 保存在您的电脑）</div>
            <div class="mono muted" style="font-size:11.5px;margin-top:2px;word-break:break-all">${esc(env.data_dir)}</div>
          </div>
          <div class="toolbar-group">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-env-open-dir">${svgIcon('folder', 13)} 打开数据目录</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-env-recheck" ${isBusy ? 'disabled' : ''}>${svgIcon('refresh', 13)} 重新检测</button>
            ${hasMissingCore ? `<button type="button" class="btn btn-primary btn-sm" id="btn-env-install-all" ${isBusy ? 'disabled' : ''}>${svgIcon('download', 13)} 一键安装全部缺失工具</button>` : ''}
          </div>
        </div>
        <div class="env-tool-list">${rowsHtml}</div>
        ${progressHtml}
      `;

      $('#modal-footer').innerHTML = `
        <button type="button" class="btn btn-danger btn-sm" id="btn-desktop-shutdown">${svgIcon('power', 13)} 退出本地后台服务</button>
        <button type="button" class="btn btn-primary" data-modal-close>完成</button>
      `;

      const logBox = $('#env-log-box');
      if (logBox) logBox.scrollTop = logBox.scrollHeight;

      const openDirBtn = $('#btn-env-open-dir');
      if (openDirBtn) {
        openDirBtn.addEventListener('click', async () => {
          try {
            await api('/api/v1/desktop/open-data-dir', { method: 'POST' });
            toast('已打开本地数据目录', 'success');
          } catch (e) { toast(`打开目录失败：${e.message}`, 'danger'); }
        });
      }

      const recheckBtn = $('#btn-env-recheck');
      if (recheckBtn) recheckBtn.addEventListener('click', () => loadEnvAndRender());

      const allBtn = $('#btn-env-install-all');
      if (allBtn) allBtn.addEventListener('click', () => triggerInstall('all'));

      $$('[data-env-install]').forEach((b) => {
        b.addEventListener('click', () => triggerInstall(b.dataset.envInstall));
      });

      const stopBtn = $('#btn-desktop-shutdown');
      if (stopBtn) {
        stopBtn.addEventListener('click', async () => {
          if (!confirm('确认退出 Xianyu Hub 本地后台服务？退出后自动发货与自动回复将暂停，直到下次重新打开软件。')) return;
          try {
            await api('/api/v1/desktop/shutdown', { method: 'POST' });
            toast('正在安全保存数据并退出本地服务...', 'info');
            setTimeout(() => {
              try {
                if (window.ipc && typeof window.ipc.postMessage === 'function') {
                  window.ipc.postMessage('quit_app');
                } else {
                  window.close();
                }
              } catch (_) {}
            }, 450);
          } catch (e) { toast(`退出失败：${e.message}`, 'danger'); }
        });
      }
    };

    const pollTask = (taskId) => {
      stopDesktopInstallPoll();
      let consecutiveErrors = 0;

      const step = async () => {
        if (mySeq !== state.modalSeq) {
          stopDesktopInstallPoll();
          return;
        }
        try {
          const res = await api(`/api/v1/desktop/env/tasks/${encodeURIComponent(taskId)}`);
          if (mySeq !== state.modalSeq) return;
          consecutiveErrors = 0;
          activeTask = res.task;

          if (activeTask.status === 'succeeded' || activeTask.status === 'failed') {
            stopDesktopInstallPoll();
            let envPayload = { env: state.desktopEnv };
            try {
              const fresh = await api('/api/v1/desktop/env', { suppressAuthRedirect: true });
              if (fresh && fresh.env) envPayload = fresh;
            } catch (_) {}
            if (envPayload.env) {
              renderEnvModal(envPayload, activeTask);
            }
            if (activeTask.status === 'succeeded') {
              toast(activeTask.message || '安装完成', 'success');
              if (state.view === 'dashboard' && state.overview) renderDashboard();
            } else {
              toast(`安装失败：${activeTask.message}`, 'danger');
            }
            return;
          }

          if (state.desktopEnv) {
            renderEnvModal({ env: state.desktopEnv }, activeTask);
          }
        } catch (err) {
          if (mySeq !== state.modalSeq) return;
          consecutiveErrors += 1;
          if (consecutiveErrors >= 5) {
            stopDesktopInstallPoll();
            toast(`查询安装进度异常：${err.message}`, 'danger');
            return;
          }
        }
        if (mySeq === state.modalSeq) {
          state.desktopInstallPoll = setTimeout(step, 900);
        }
      };

      state.desktopInstallPoll = setTimeout(step, 900);
    };

    const triggerInstall = async (target) => {
      try {
        const res = await api('/api/v1/desktop/env/install', {
          method: 'POST',
          body: { target },
        });
        activeTask = res.task;
        renderEnvModal({ env: state.desktopEnv }, activeTask);
        pollTask(activeTask.task_id);
      } catch (e) {
        toast(`启动安装失败：${e.message}`, 'danger');
      }
    };

    const loadEnvAndRender = async () => {
      try {
        const data = await api('/api/v1/desktop/env');
        const running = (data.tasks || []).find((t) => t.status === 'running');
        if (running) {
          activeTask = running;
        }
        renderEnvModal(data, activeTask);
        if (running) {
          pollTask(running.task_id);
        } else if (autoInstallTarget) {
          const target = autoInstallTarget;
          autoInstallTarget = null;
          triggerInstall(target);
        }
      } catch (e) {
        if (mySeq === state.modalSeq) {
          $('#modal-body').innerHTML = `<div class="empty-box text-danger">检测本机环境失败：${esc(e.message)}</div>`;
        }
      }
    };

    loadEnvAndRender();
  }

  function openChangePasswordModal() {
    showModal({
      title: '修改我的登录密码',
      size: 'modal-sm',
      bodyHtml: `
        <form id="change-pw-form">
          <div class="field"><label>当前密码 *</label><input name="current_password" type="password" required /></div>
          <div class="field"><label>新密码（至少 8 位）*</label><input name="new_password" type="password" required /></div>
          <div class="field"><label>确认新密码 *</label><input name="new_password2" type="password" required /></div>
        </form>
      `,
      footerHtml: `
        <button class="btn btn-ghost" data-modal-close>取消</button>
        <button class="btn btn-primary" id="btn-save-my-pw">保存新密码</button>
      `,
      onMount: () => {
        $('#btn-save-my-pw').addEventListener('click', async () => {
          const fd = new FormData($('#change-pw-form'));
          const cur = String(fd.get('current_password') || '');
          const n1 = String(fd.get('new_password') || '');
          const n2 = String(fd.get('new_password2') || '');
          if (n1 !== n2) return toast('两次输入的新密码不一致', 'warn');
          try {
            await api('/api/v1/auth/password', {
              method: 'POST',
              body: { current_password: cur, new_password: n1 },
            });
            toast('密码修改成功，其他设备已自动下线', 'success');
            closeModal();
          } catch (e) { toast(`修改失败：${e.message}`, 'danger'); }
        });
      },
    });
  }

  // --------------------------------------------------------------------------
  // Shared Action Bindings
  // --------------------------------------------------------------------------
  function bindAccountQuickActions() {
    $$('[data-acc-relogin]').forEach((b) => b.addEventListener('click', () => {
      const acc = state.accounts.find((x) => x.id === Number(b.dataset.accRelogin));
      if (acc) openAccountReloginModal(acc);
    }));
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
          body: { reason: '后台手动暂停' },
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
  // Theme, Auth Handlers & Boot
  // --------------------------------------------------------------------------
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }

  function toggleTheme() {
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  }

  function init() {
    applyTheme(localStorage.getItem(THEME_KEY) || 'light');

    $('#btn-theme').addEventListener('click', toggleTheme);
    $('#btn-auth-theme').addEventListener('click', toggleTheme);
    $('#btn-refresh').addEventListener('click', async () => {
      const btn = $('#btn-refresh');
      if (state.view === 'items' && state.accounts.length) {
        const selectedAccId = Number(state.itemAccountId || ($('#item-action-account') && $('#item-action-account').value) || 0);
        const targetIds = selectedAccId
          ? [selectedAccId]
          : state.accounts.filter((a) => a.has_cookie).map((a) => a.id);
        if (targetIds.length) {
          btn.disabled = true;
          try {
            let syncedTotal = 0;
            for (const aid of targetIds) {
              const res = await api(`/api/v1/accounts/${aid}/items/sync`, {
                method: 'POST',
                body: { max_pages: 3, page_size: 20, fetch_details: false },
              });
              syncedTotal += res.fetched_count || 0;
              // 若走个人版列表（无 SKU），自动补抓详情以刷新 SKU 变更
              if (res.source !== 'seller' && (res.fetched_count || 0) > 0) {
                await api(`/api/v1/accounts/${aid}/items/sync`, {
                  method: 'POST',
                  body: { max_pages: 3, page_size: 20, fetch_details: true },
                });
              }
            }
            toast(`已同步闲鱼最新商品与 SKU（共 ${syncedTotal} 件在售）`, 'success');
          } catch (e) {
            toast(`同步闲鱼最新商品失败：${e.message}，已刷新本地列表`, 'warn');
          } finally {
            btn.disabled = false;
          }
        }
      }
      refreshCurrentView();
    });
    $('#btn-menu').addEventListener('click', () => {
      if ($('#sidebar').classList.contains('open')) closeSidebar();
      else openSidebar();
    });
    const sidebarClose = $('#btn-sidebar-close');
    if (sidebarClose) sidebarClose.addEventListener('click', closeSidebar);
    const sidebarBackdrop = $('#sidebar-backdrop');
    if (sidebarBackdrop) sidebarBackdrop.addEventListener('click', closeSidebar);

    $('#btn-change-pw').addEventListener('click', openChangePasswordModal);
    const desktopEnvBtn = $('#btn-desktop-env');
    if (desktopEnvBtn) desktopEnvBtn.addEventListener('click', () => openDesktopEnvModal());
    $('#btn-logout').addEventListener('click', async () => {
      try {
        await api('/api/v1/auth/logout', { method: 'POST', suppressAuthRedirect: true });
      } catch (_) {}
      toast('已安全退出登录', 'info');
      showAuthScreen('login');
    });

    $('#modal-close').addEventListener('click', closeModal);
    $('#modal-box').addEventListener('click', (e) => {
      if (e.target.closest('[data-modal-close]')) closeModal();
    });
    $('#modal-backdrop').addEventListener('click', (e) => {
      if (e.target === $('#modal-backdrop')) closeModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (!$('#modal-backdrop').classList.contains('hidden')) closeModal();
        else if ($('#sidebar').classList.contains('open')) closeSidebar();
      }
    });

    $$('.nav-item').forEach((b) => b.addEventListener('click', () => setView(b.dataset.view)));
    $$('.tabbar-item').forEach((b) => b.addEventListener('click', () => setView(b.dataset.view)));

    $('#auth-tab-login').addEventListener('click', () => switchAuthTab('login'));
    $('#auth-tab-register').addEventListener('click', () => switchAuthTab('register'));

    $('#login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('#login-error');
      errEl.classList.add('hidden');
      const fd = new FormData(e.target);
      const btn = $('#btn-login-submit');
      btn.disabled = true;
      try {
        const res = await api('/api/v1/auth/login', {
          method: 'POST',
          suppressAuthRedirect: true,
          body: {
            username: String(fd.get('username') || '').trim(),
            password: String(fd.get('password') || ''),
          },
        });
        const ln = $('#login-notice');
        if (ln) ln.classList.add('hidden');
        toast(`欢迎回来，${res.user.display_name || res.user.username}`, 'success');
        const me = await api('/api/v1/auth/me', { suppressAuthRedirect: true });
        enterConsole(me.user, !!me.sidecar_enabled, !!me.desktop_mode);
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    $('#register-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = $('#register-error');
      errEl.classList.add('hidden');
      const fd = new FormData(e.target);
      const pw = String(fd.get('password') || '');
      const pw2 = String(fd.get('password2') || '');
      if (pw !== pw2) {
        errEl.textContent = '两次输入的密码不一致';
        errEl.classList.remove('hidden');
        return;
      }
      const btn = $('#btn-register-submit');
      btn.disabled = true;
      try {
        const regUsername = String(fd.get('username') || '').trim();
        const regRes = await api('/api/v1/auth/register', {
          method: 'POST',
          suppressAuthRedirect: true,
          body: {
            invite_code: String(fd.get('invite_code') || '').trim(),
            username: regUsername,
            display_name: String(fd.get('display_name') || '').trim() || null,
            email: String(fd.get('email') || '').trim() || null,
            password: pw,
          },
        });
        // 清理地址栏中的 invite 参数
        if (location.search.includes('invite=')) {
          history.replaceState({}, '', location.pathname);
        }
        if (regRes && regRes.require_login) {
          e.target.reset();
          switchAuthTab('login');
          $('#login-username').value = regUsername;
          $('#login-password').value = '';
          const ln = $('#login-notice');
          if (ln) {
            ln.textContent = '注册成功！请使用刚注册的账号和密码登录进入系统。';
            ln.classList.remove('hidden');
          }
          $('#login-password').focus();
          toast('注册成功，请登录账号进入系统', 'success');
        } else {
          toast('注册成功！已为您自动登录', 'success');
          const me = await api('/api/v1/auth/me', { suppressAuthRedirect: true });
          enterConsole(me.user, !!me.sidecar_enabled, !!me.desktop_mode);
        }
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    checkSessionAndBoot();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
