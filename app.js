/* SpendLens - Client-side AES-256-GCM decrypted Expense Tracker */

const STORAGE_KEY = 'spendlens_pin';
const THEME_KEY = 'spendlens_theme';
const DATA_URL = './data/transactions.enc.json';

function getTheme() {
  return document.documentElement.getAttribute('data-theme') || 'dark';
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem(THEME_KEY, theme);
  const icon = theme === 'light' ? '🌙' : '☀️';
  if (el('themeBtn')) el('themeBtn').textContent = icon;
  if (el('lockThemeBtn')) el('lockThemeBtn').textContent = icon;
  const meta = el('themeColorMeta');
  if (meta) meta.setAttribute('content', theme === 'light' ? '#f4f6fb' : '#070b14');
  if (state.data) renderCharts((state.data.transactions || []).filter((t) => t.date && t.date.startsWith(state.selectedMonth)));
}

function toggleTheme() {
  applyTheme(getTheme() === 'light' ? 'dark' : 'light');
}

let state = {
  data: null,
  selectedMonth: null, // 'YYYY-MM'
  filter: 'all',
  search: '',
  includeBills: false,
  dailyChart: null,
  methodChart: null,
};

const el = (id) => document.getElementById(id);

function formatINR(num) {
  return '₹' + Number(num || 0).toLocaleString('en-IN', {
    minimumFractionDigits: Number(num) % 1 === 0 ? 0 : 2,
    maximumFractionDigits: 2,
  });
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function decryptPayload(encObj, passphrase) {
  const enc = new TextEncoder();
  const salt = b64ToBytes(encObj.salt);
  const iv = b64ToBytes(encObj.iv);
  const ciphertext = b64ToBytes(encObj.ciphertext);
  const tag = b64ToBytes(encObj.tag);

  // Web Crypto expects ciphertext || tag concatenated
  const combined = new Uint8Array(ciphertext.length + tag.length);
  combined.set(ciphertext, 0);
  combined.set(tag, ciphertext.length);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase.trim()),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  const key = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: encObj.iterations || 100000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  const plainBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    combined
  );

  return JSON.parse(new TextDecoder().decode(plainBuffer));
}

async function loadAndUnlock(pin, savePin = false) {
  const errEl = el('unlockError');
  errEl.textContent = '';
  try {
    const resp = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: 'no-store' });
    if (!resp.ok) throw new Error('Could not load encrypted data file.');
    const encObj = await resp.json();
    const decrypted = await decryptPayload(encObj, pin);

    state.data = decrypted;
    if (savePin) {
      localStorage.setItem(STORAGE_KEY, pin);
    }

    const months = getAvailableMonths(decrypted.transactions || []);
    if (!state.selectedMonth || !months.includes(state.selectedMonth)) {
      state.selectedMonth = months[months.length - 1] || currentMonthKey();
    }

    el('lockScreen').classList.add('hidden');
    el('app').classList.remove('hidden');
    render();
    return true;
  } catch (err) {
    console.error(err);
    errEl.textContent = 'Invalid PIN or failed to decrypt data.';
    return false;
  }
}

function currentMonthKey() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

function getAvailableMonths(txs) {
  const set = new Set([currentMonthKey()]);
  for (const t of txs) {
    if (t.date && t.date.length >= 7) set.add(t.date.slice(0, 7));
  }
  return Array.from(set).sort();
}

function formatMonthLabel(ym) {
  const [y, m] = ym.split('-').map(Number);
  return new Date(y, m - 1, 1).toLocaleDateString('en-IN', { month: 'long', year: 'numeric' });
}

function shiftMonth(ym, delta) {
  const [y, m] = ym.split('-').map(Number);
  const d = new Date(y, m - 1 + delta, 1);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

function formatDayHeader(dateStr) {
  const [y, m, d] = dateStr.split('-').map(Number);
  return new Date(y, m - 1, d).toLocaleDateString('en-IN', {
    weekday: 'short',
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  });
}

function formatTime12(timeStr) {
  if (!timeStr) return '';
  const [hStr, mStr] = timeStr.split(':');
  let h = Number(hStr);
  const m = mStr || '00';
  const ampm = h >= 12 ? 'PM' : 'AM';
  h = h % 12 || 12;
  return `${h}:${m} ${ampm}`;
}

function isBillPayment(t) {
  return t.category === 'Bill Payment' || t.category === 'CC Bill Payment' || t.isBillPayment === true;
}

function isInvestment(t) {
  return t.category === 'Investments / SIP';
}

function isInsurance(t) {
  return t.category === 'Insurance';
}

function isCredit(t) {
  return (t.type || 'debit').toLowerCase() === 'credit';
}

function categoryIcon(cat) {
  const map = {
    'Food & Dining': '🍔',
    'Movies & Entertainment': '🎬',
    'Shopping': '🛍️',
    'Travel': '✈️',
    'Bills & Utilities': '💡',
    'Health': '💊',
    'Insurance': '🛡️',
    'Investments / SIP': '📈',
    'CC Bill Payment': '🧾',
    'Bill Payment': '🧾',
    'Income': '↙️',
    'Transfers': '🏦',
  };
  return map[cat] || '💳';
}

function methodStyle(t) {
  if (isCredit(t)) return { cls: 'credit', emoji: '↙️', label: 'Credit' };
  if (isBillPayment(t)) return { cls: 'bill', emoji: '🧾', label: 'CC Bill' };
  if (isInvestment(t)) return { cls: 'invest', emoji: '📈', label: 'SIP' };
  if (isInsurance(t)) return { cls: 'insurance', emoji: '🛡️', label: 'Insurance' };
  const cat = t.category || 'Other';
  const m = (t.method || '').toLowerCase();
  if (m.includes('credit')) return { cls: 'card', emoji: categoryIcon(cat), label: cat === 'Other' ? 'Credit Card' : cat };
  if (m.includes('upi')) return { cls: 'upi', emoji: categoryIcon(cat), label: 'UPI' };
  return { cls: 'bank', emoji: categoryIcon(cat), label: cat === 'Transfers' ? 'Bank Transfer' : cat };
}

function render() {
  if (!state.data) return;
  const allTxs = (state.data.transactions || []).filter((t) => t.date && t.date.startsWith(state.selectedMonth));

  // Update header metadata
  if (state.data.lastUpdated) {
    const dt = new Date(state.data.lastUpdated);
    el('lastUpdated').textContent = `Updated ${dt.toLocaleString('en-IN', {
      day: 'numeric',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    })}`;
  }
  el('monthLabel').textContent = formatMonthLabel(state.selectedMonth);
  el('txCountLabel').textContent = `${allTxs.length} transaction${allTxs.length === 1 ? '' : 's'}`;

  // Calculate KPIs across 4 clean buckets
  let cardSum = 0, cardCnt = 0;
  let bankSpendSum = 0;
  let investSum = 0, investCnt = 0;
  let billSum = 0, billCnt = 0;
  let creditSum = 0, creditCnt = 0;

  for (const t of allTxs) {
    const amt = Number(t.amount || 0);
    if (isCredit(t)) {
      creditSum += amt;
      creditCnt++;
    } else if (isBillPayment(t)) {
      billSum += amt;
      billCnt++;
    } else if (isInvestment(t)) {
      investSum += amt;
      investCnt++;
    } else if ((t.method || '').toLowerCase().includes('credit')) {
      cardSum += amt;
      cardCnt++;
    } else {
      bankSpendSum += amt;
    }
  }

  const realSpend = cardSum + bankSpendSum + (state.includeBills ? billSum : 0);
  const netFlow = creditSum - realSpend - investSum;
  const activeDays = new Set(
    allTxs.filter((t) => !isCredit(t) && !isInvestment(t) && (state.includeBills || !isBillPayment(t))).map((t) => t.date)
  ).size;

  el('kpiTotal').textContent = formatINR(realSpend);
  el('kpiAvg').textContent = activeDays ? `Avg ${formatINR(realSpend / activeDays)} / active day` : 'No spend yet';
  el('kpiInvest').textContent = formatINR(investSum);
  el('kpiInvestCount').textContent = `${investCnt} txn${investCnt === 1 ? '' : 's'} (wealth)`;
  el('kpiCredit').textContent = `+${formatINR(creditSum)}`;
  el('kpiCreditCount').textContent = `${creditCnt} txn${creditCnt === 1 ? '' : 's'}`;
  const netEl = el('kpiNet');
  netEl.textContent = `${netFlow >= 0 ? '+' : '-'}${formatINR(Math.abs(netFlow))}`;
  netEl.className = `kpi-value ${netFlow >= 0 ? 'text-emerald' : 'text-rose'}`;
  el('kpiNetHint').textContent = netFlow >= 0 ? 'Surplus after SIP' : 'Deficit after SIP';

  el('kpiCard').textContent = formatINR(cardSum);
  el('kpiCardCount').textContent = `${cardCnt} txn${cardCnt === 1 ? '' : 's'}`;
  el('kpiBills').textContent = formatINR(billSum);
  el('kpiBillsCount').textContent = `${billCnt} txn${billCnt === 1 ? '' : 's'}`;

  renderCharts(allTxs);
  renderTopMerchants(allTxs);
  renderTimeline(allTxs);
}

function renderCharts(monthTxs) {
  if (typeof Chart === 'undefined') return;

  const [y, m] = state.selectedMonth.split('-').map(Number);
  const daysInMonth = new Date(y, m, 0).getDate();
  const dailyDebits = Array(daysInMonth).fill(0);
  const dailyCredits = Array(daysInMonth).fill(0);
  const catTotals = {};

  for (const t of monthTxs) {
    const day = Number(t.date.slice(8, 10));
    if (day < 1 || day > daysInMonth) continue;
    const amt = Number(t.amount || 0);
    if (isCredit(t)) {
      dailyCredits[day - 1] += amt;
    } else {
      if (!state.includeBills && isBillPayment(t)) continue;
      dailyDebits[day - 1] += amt;
      const cat = t.category || 'Other';
      catTotals[cat] = (catTotals[cat] || 0) + amt;
    }
  }

  const labels = Array.from({ length: daysInMonth }, (_, i) => String(i + 1));
  const isLight = getTheme() === 'light';
  const tickColor = isLight ? '#64748b' : '#8b9bb4';
  const legendColor = isLight ? '#334155' : '#cbd5e1';
  const gridColor = isLight ? 'rgba(15,23,42,0.06)' : 'rgba(255,255,255,0.05)';
  const emptySlice = isLight ? '#e2e8f0' : '#1f2a44';

  if (state.dailyChart) state.dailyChart.destroy();
  state.dailyChart = new Chart(el('dailyChart'), {
    type: 'bar',
    data: {
      labels,
      datasets: [
        {
          label: 'Debit (₹)',
          data: dailyDebits,
          backgroundColor: isLight ? 'rgba(79, 70, 229, 0.85)' : 'rgba(129, 140, 248, 0.85)',
          borderRadius: 4,
        },
        {
          label: 'Credit (₹)',
          data: dailyCredits,
          backgroundColor: isLight ? 'rgba(5, 150, 105, 0.85)' : 'rgba(52, 211, 153, 0.85)',
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: 'bottom',
          labels: { color: legendColor, font: { size: 11, weight: '600' }, boxWidth: 10, padding: 12 },
        },
      },
      scales: {
        x: {
          ticks: { color: tickColor, font: { size: 10 }, maxTicksLimit: 11 },
          grid: { display: false },
        },
        y: {
          ticks: {
            color: tickColor,
            font: { size: 10 },
            callback: (v) => (v >= 1000 ? `₹${v / 1000}k` : `₹${v}`),
          },
          grid: { color: gridColor },
        },
      },
    },
  });

  const sortedCats = Object.entries(catTotals).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const cLabels = sortedCats.length ? sortedCats.map(([k]) => k) : ['No spend'];
  const cVals = sortedCats.length ? sortedCats.map(([, v]) => v) : [1];
  const palette = isLight
    ? ['#4f46e5', '#0284c7', '#0d9488', '#db2777', '#d97706', '#e11d48']
    : ['#818cf8', '#38bdf8', '#2dd4bf', '#f472b6', '#fbbf24', '#fb7185'];

  if (state.methodChart) state.methodChart.destroy();
  state.methodChart = new Chart(el('categoryChart'), {
    type: 'doughnut',
    data: {
      labels: cLabels,
      datasets: [
        {
          data: cVals,
          backgroundColor: sortedCats.length ? palette.slice(0, cVals.length) : [emptySlice],
          borderWidth: 0,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '64%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: { color: legendColor, font: { size: 10, weight: '600' }, boxWidth: 9, padding: 10 },
        },
      },
    },
  });
}

function renderTopMerchants(monthTxs) {
  const wrap = el('topMerchants');
  if (!wrap) return;
  const totals = {};
  let grandTotal = 0;
  for (const t of monthTxs) {
    if (isCredit(t) || isBillPayment(t)) continue;
    const name = t.merchant || t.account || 'Other';
    const amt = Number(t.amount || 0);
    totals[name] = (totals[name] || 0) + amt;
    grandTotal += amt;
  }
  const top = Object.entries(totals).sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (!top.length) {
    wrap.innerHTML = `<div class="empty-state" style="padding:14px;">No spend entries yet.</div>`;
    return;
  }
  const maxVal = top[0][1] || 1;
  wrap.innerHTML = top
    .map(([name, val], idx) => {
      const pct = Math.max(4, Math.round((val / maxVal) * 100));
      const share = grandTotal ? Math.round((val / grandTotal) * 100) : 0;
      return `<div class="m-row">
        <div class="m-top">
          <div class="m-left">
            <span class="m-rank">${idx + 1}</span>
            <span class="m-name">${escapeHtml(name)}</span>
          </div>
          <div class="m-amt-wrap">
            <span class="m-amt">${formatINR(val)}</span>
            <span class="m-pct">${share}%</span>
          </div>
        </div>
        <div class="m-bar-bg"><div class="m-bar-fill" style="width:${pct}%"></div></div>
      </div>`;
    })
    .join('');
}

function renderTimeline(monthTxs) {
  const q = state.search.trim().toLowerCase();
  const filtered = monthTxs
    .filter((t) => {
      if (state.filter === 'credit') return isCredit(t);
      if (state.filter === 'spend') return !isCredit(t) && !isInvestment(t) && !isBillPayment(t);
      if (state.filter === 'Investments / SIP') return isInvestment(t);
      if (state.filter === 'Insurance') return isInsurance(t);
      if (state.filter === 'Bill Payment') return isBillPayment(t);
      if (state.filter !== 'all') {
        if (isBillPayment(t) && !state.includeBills) return false;
        return (t.method || '').toLowerCase() === state.filter.toLowerCase();
      }
      return true;
    })
    .filter((t) => {
      if (!q) return true;
      return [t.merchant, t.account, t.method, t.category, t.type, t.notes]
        .filter(Boolean)
        .some((s) => s.toLowerCase().includes(q));
    })
    .sort((a, b) => `${b.date}T${b.time || '00:00'}`.localeCompare(`${a.date}T${a.time || '00:00'}`));

  const container = el('timeline');
  if (!filtered.length) {
    container.innerHTML = `<div class="empty-state">No transactions match this view for ${formatMonthLabel(state.selectedMonth)}.</div>`;
    return;
  }

  const byDay = new Map();
  for (const t of filtered) {
    if (!byDay.has(t.date)) byDay.set(t.date, []);
    byDay.get(t.date).push(t);
  }

  let html = '';
  for (const [date, items] of byDay.entries()) {
    const dayDebit = items
      .filter((t) => !isCredit(t) && (state.includeBills || !isBillPayment(t)))
      .reduce((sum, t) => sum + Number(t.amount || 0), 0);
    const dayCredit = items
      .filter((t) => isCredit(t))
      .reduce((sum, t) => sum + Number(t.amount || 0), 0);

    const summaryParts = [];
    if (dayCredit > 0) summaryParts.push(`<span class="text-emerald">+${formatINR(dayCredit)}</span>`);
    if (dayDebit > 0 || !summaryParts.length) summaryParts.push(`-${formatINR(dayDebit)}`);

    html += `<div class="day-group">
      <div class="day-header">
        <span>${formatDayHeader(date)}</span>
        <span class="day-total">${summaryParts.join(' &nbsp; ')}</span>
      </div>`;

    for (const t of items) {
      const st = methodStyle(t);
      const cred = isCredit(t);
      const timeStr = formatTime12(t.time);
      html += `<div class="tx-row">
        <div class="tx-left">
          <div class="tx-icon ${st.cls}">${st.emoji}</div>
          <div class="tx-info">
            <div class="tx-merchant">${escapeHtml(t.merchant || 'Transaction')}</div>
            <div class="tx-meta">
              <span class="tx-badge ${st.cls}">${st.label}</span>
              ${timeStr ? `<span>${timeStr}</span>` : ''}
              ${t.account ? `<span>• ${escapeHtml(t.account)}</span>` : ''}
            </div>
          </div>
        </div>
        <div class="tx-amount ${cred ? 'is-credit' : 'is-debit'}">${cred ? '+' : '-'}${formatINR(t.amount)}</div>
      </div>`;
    }
    html += `</div>`;
  }
  container.innerHTML = html;
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function bindEvents() {
  if (el('themeBtn')) el('themeBtn').addEventListener('click', toggleTheme);
  if (el('lockThemeBtn')) el('lockThemeBtn').addEventListener('click', toggleTheme);

  el('unlockForm').addEventListener('submit', (e) => {
    e.preventDefault();
    loadAndUnlock(el('pinInput').value, el('rememberPin').checked);
  });

  el('lockBtn').addEventListener('click', () => {
    localStorage.removeItem(STORAGE_KEY);
    state.data = null;
    el('pinInput').value = '';
    el('app').classList.add('hidden');
    el('lockScreen').classList.remove('hidden');
  });

  el('refreshBtn').addEventListener('click', () => {
    const pin = localStorage.getItem(STORAGE_KEY);
    if (pin) loadAndUnlock(pin, true);
  });

  el('prevMonth').addEventListener('click', () => {
    state.selectedMonth = shiftMonth(state.selectedMonth, -1);
    render();
  });

  el('nextMonth').addEventListener('click', () => {
    state.selectedMonth = shiftMonth(state.selectedMonth, 1);
    render();
  });

  el('includeBills').addEventListener('change', (e) => {
    state.includeBills = e.target.checked;
    render();
  });

  el('searchInput').addEventListener('input', (e) => {
    state.search = e.target.value;
    renderTimeline((state.data?.transactions || []).filter((t) => t.date?.startsWith(state.selectedMonth)));
  });

  el('filterChips').addEventListener('click', (e) => {
    const btn = e.target.closest('.chip');
    if (!btn) return;
    document.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
    btn.classList.add('active');
    state.filter = btn.dataset.filter;
    renderTimeline((state.data?.transactions || []).filter((t) => t.date?.startsWith(state.selectedMonth)));
  });
}

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  });
}

bindEvents();
applyTheme(getTheme());
const savedPin = localStorage.getItem(STORAGE_KEY);
if (savedPin) {
  loadAndUnlock(savedPin, true);
}
