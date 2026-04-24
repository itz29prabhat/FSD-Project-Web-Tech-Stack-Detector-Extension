/**
 * popup.js — Web Tech Stack Detector v2
 * =======================================
 * Controls the redesigned popup with:
 *   - Tech Stack tab (filterable grid)
 *   - Languages tab (detected programming languages)
 *   - Suggestions tab (AI-style improvement tips)
 */

// ─── Constants ───────────────────────────────────────────────────────────────

const LANGUAGE_CATEGORIES = ['Language', 'Language (Runtime)'];

// ─── State ───────────────────────────────────────────────────────────────────

let allTech       = [];     // all detected technologies
let allSugs       = [];     // all improvement suggestions
let activeFilter  = 'all';  // stack tab category filter
let activeTab     = 'stack';

// ─── DOM shortcuts ───────────────────────────────────────────────────────────

const $  = (id) => document.getElementById(id);
const el = {
  scanOverlay:  $('scanOverlay'),
  errorScreen:  $('errorScreen'),
  errorMsg:     $('errorMsg'),
  retryBtn:     $('retryBtn'),
  appShell:     $('appShell'),
  brandUrl:     $('brandUrl'),
  themeBtn:     $('themeBtn'),
  refreshBtn:   $('refreshBtn'),
  statTotal:    $('statTotal'),
  statHigh:     $('statHigh'),
  statMed:      $('statMed'),
  statLow:      $('statLow'),
  statSug:      $('statSug'),
  sugCount:     $('sugCount'),
  catBar:       $('catBar'),
  techGrid:     $('techGrid'),
  stackEmpty:   $('stackEmpty'),
  langList:     $('langList'),
  langEmpty:    $('langEmpty'),
  sugList:      $('sugList'),
  panelStack:   $('panelStack'),
  panelLanguages:$('panelLanguages'),
  panelSuggestions:$('panelSuggestions'),
  scanMeta:     $('scanMeta'),
};

// ─── Theme ───────────────────────────────────────────────────────────────────

function initTheme() {
  chrome.storage.local.get('theme', ({ theme }) => applyTheme(theme || 'dark'));
}

function applyTheme(t) {
  document.body.dataset.theme = t;
  el.themeBtn.textContent = t === 'dark' ? '◑' : '◐';
  chrome.storage.local.set({ theme: t });
}

el.themeBtn.addEventListener('click', () => {
  applyTheme(document.body.dataset.theme === 'dark' ? 'light' : 'dark');
});

// ─── Tabs ─────────────────────────────────────────────────────────────────────

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeTab = btn.dataset.tab;

    el.panelStack.classList.toggle('active', activeTab === 'stack');
    el.panelLanguages.classList.toggle('active', activeTab === 'languages');
    el.panelSuggestions.classList.toggle('active', activeTab === 'suggestions');

    // Show/hide category bar only on stack tab
    el.catBar.style.display = activeTab === 'stack' ? 'flex' : 'none';
  });
});

// ─── Screens ─────────────────────────────────────────────────────────────────

function showScan()  {
  el.scanOverlay.style.display  = 'flex';
  el.errorScreen.style.display  = 'none';
  el.appShell.style.display     = 'none';
}

function showError(msg) {
  el.scanOverlay.style.display  = 'none';
  el.errorScreen.style.display  = 'flex';
  el.appShell.style.display     = 'none';
  el.errorMsg.textContent = msg;
}

function showApp() {
  el.scanOverlay.style.display  = 'none';
  el.errorScreen.style.display  = 'none';
  el.appShell.style.display     = 'flex';
  el.appShell.style.flexDirection = 'column';
}

// ─── Render Stats ─────────────────────────────────────────────────────────────

function renderStats(technologies, suggestions) {
  const counts = { high: 0, medium: 0, low: 0 };
  technologies.forEach(t => counts[t.confidence]++);
  el.statTotal.querySelector('.sp-num').textContent = technologies.length;
  el.statHigh.textContent  = counts.high;
  el.statMed.textContent   = counts.medium;
  el.statLow.textContent   = counts.low;
  el.sugCount.textContent  = suggestions.length;
}

// ─── Render Category Bar ─────────────────────────────────────────────────────

function renderCatBar(technologies) {
  // Non-language tech categories only
  const stackTech = technologies.filter(t => !LANGUAGE_CATEGORIES.includes(t.category));
  const cats = [...new Set(stackTech.map(t => t.category))].sort();

  el.catBar.innerHTML = '';

  const allBtn = document.createElement('button');
  allBtn.className = 'cat-btn active';
  allBtn.dataset.filter = 'all';
  allBtn.textContent = 'ALL';
  el.catBar.appendChild(allBtn);

  cats.forEach(cat => {
    const btn = document.createElement('button');
    btn.className = 'cat-btn';
    btn.dataset.filter = cat;
    btn.textContent = cat.toUpperCase();
    el.catBar.appendChild(btn);
  });

  el.catBar.querySelectorAll('.cat-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      el.catBar.querySelectorAll('.cat-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeFilter = btn.dataset.filter;
      renderStack(technologies);
    });
  });
}

// ─── Render Stack Grid ────────────────────────────────────────────────────────

function renderStack(technologies) {
  const stackTech = technologies.filter(t => !LANGUAGE_CATEGORIES.includes(t.category));
  const filtered  = activeFilter === 'all'
    ? stackTech
    : stackTech.filter(t => t.category === activeFilter);

  if (filtered.length === 0) {
    el.techGrid.style.display = 'none';
    el.stackEmpty.style.display = 'flex';
    return;
  }

  el.techGrid.style.display = 'grid';
  el.stackEmpty.style.display = 'none';

  el.techGrid.innerHTML = filtered.map((tech, i) => {
    const confCls = `conf-${tech.confidence}`;
    const confLabel = tech.confidence.toUpperCase().slice(0, 3);
    const ver = tech.version ? `<span class="ver-tag">v${esc(tech.version)}</span>` : '';
    const evidence = tech.evidence ? `<div class="evidence-text">🔍 ${esc(tech.evidence)}</div>` : '';

    return `
      <div class="tech-card" style="--card-color: ${tech.color}; animation-delay:${i * 35}ms"
           data-idx="${i}" data-open="false">
        <div class="card-row1">
          <div class="card-icon">${esc(tech.icon)}</div>
          <div class="card-meta">
            <div class="card-name">${esc(tech.name)}</div>
            <div class="card-cat">${esc(tech.category)}</div>
          </div>
          <span class="conf-badge ${confCls}">${confLabel}</span>
        </div>
        ${ver || evidence ? `
        <div class="card-row2">
          ${ver}
          ${evidence}
        </div>` : ''}
        ${evidence ? `<button class="card-detail-toggle">▸ Evidence</button>` : ''}
      </div>`;
  }).join('');

  // Evidence toggle per card
  el.techGrid.querySelectorAll('.card-detail-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const card = btn.closest('.tech-card');
      const open = card.dataset.open === 'true';
      card.dataset.open = String(!open);
      const evText = card.querySelector('.evidence-text');
      if (evText) evText.style.display = open ? 'none' : 'block';
      btn.textContent = open ? '▸ Evidence' : '▾ Evidence';
    });
  });
}

// ─── Render Languages ─────────────────────────────────────────────────────────

function renderLanguages(technologies) {
  const langs = technologies.filter(t => LANGUAGE_CATEGORIES.includes(t.category));

  if (langs.length === 0) {
    el.langList.innerHTML = '';
    el.langEmpty.style.display = 'flex';
    return;
  }

  el.langEmpty.style.display = 'none';

  el.langList.innerHTML = langs.map((lang, i) => {
    const confCls   = `conf-${lang.confidence}`;
    const confLabel = lang.confidence.toUpperCase().slice(0, 3);
    const ver = lang.version ? ` · v${esc(lang.version)}` : '';

    return `
      <div class="lang-row-wrap" style="animation-delay:${i * 40}ms">
        <div class="lang-row" data-open="false">
          <div class="lang-dot" style="background: ${lang.color}; --lang-color: ${lang.color}"></div>
          <div class="lang-name">${esc(lang.name)}${ver}</div>
          <div class="lang-category">${esc(lang.category)}</div>
          <span class="conf-badge ${confCls}">${confLabel}</span>
        </div>
        ${lang.evidence ? `<div class="lang-evidence">🔍 ${esc(lang.evidence)}</div>` : ''}
      </div>`;
  }).join('');

  // Click lang row to toggle evidence
  el.langList.querySelectorAll('.lang-row').forEach(row => {
    row.addEventListener('click', () => {
      const wrap = row.closest('.lang-row-wrap');
      wrap.classList.toggle('open');
    });
  });
}

// ─── Render Suggestions ───────────────────────────────────────────────────────

function renderSuggestions(suggestions) {
  if (suggestions.length === 0) {
    el.sugList.innerHTML = `
      <div class="empty-state" style="margin-top:16px">
        <span>✅</span>
        <p>No major improvements detected. The stack looks solid!</p>
      </div>`;
    return;
  }

  // Group by priority
  const order = ['high', 'medium', 'low'];

  el.sugList.innerHTML = suggestions
    .sort((a, b) => order.indexOf(a.priority) - order.indexOf(b.priority))
    .map((sug, i) => `
      <div class="sug-card sug-${sug.priority}" style="animation-delay:${i * 40}ms">
        <div class="sug-header">
          <div class="sug-icon">${sug.icon}</div>
          <div class="sug-right">
            <div class="sug-title">${esc(sug.title)}</div>
            <span class="sug-priority">${sug.priority.toUpperCase()}</span>
          </div>
        </div>
        <div class="sug-desc">${esc(sug.description)}</div>
        <span class="sug-cat-tag">${esc(sug.category)}</span>
      </div>
    `).join('');
}

// ─── Main Detection Runner ────────────────────────────────────────────────────

function runDetection() {
  const t0 = Date.now();
  showScan();

  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    if (!tab?.id) { showError('Could not access the active tab.'); return; }

    // Set URL display
    try {
      const u = new URL(tab.url);
      el.brandUrl.textContent = u.hostname + (u.pathname !== '/' ? u.pathname.slice(0, 28) : '');
    } catch {
      el.brandUrl.textContent = tab.url || '…';
    }

    // Block browser internal pages
    if (!tab.url || /^(chrome|about|chrome-extension):/.test(tab.url)) {
      showError('Tech detection doesn\'t work on browser-internal pages.\nNavigate to any real website and try again.');
      return;
    }

    // Inject (or re-inject) content script then message it
    chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] }, () => {
      chrome.tabs.sendMessage(tab.id, { action: 'detect' }, (response) => {
        if (chrome.runtime.lastError || !response?.success) {
          showError('Could not communicate with the page.\nTry refreshing the page and reopening the extension.');
          return;
        }

        const elapsed = Date.now() - t0;
        el.scanMeta.textContent = `Scanned in ${elapsed}ms`;

        allTech = response.technologies || [];
        allSugs = response.suggestions  || [];

        renderStats(allTech, allSugs);
        renderCatBar(allTech);
        renderStack(allTech);
        renderLanguages(allTech);
        renderSuggestions(allSugs);

        // Cache
        chrome.storage.local.set({
          [`cache_${tab.id}`]: { technologies: allTech, suggestions: allSugs, url: tab.url, ts: Date.now() }
        });

        showApp();
      });
    });
  });
}

// ─── Controls ─────────────────────────────────────────────────────────────────

el.refreshBtn.addEventListener('click', () => { activeFilter = 'all'; runDetection(); });
el.retryBtn.addEventListener('click',   () => runDetection());

// ─── Utility ──────────────────────────────────────────────────────────────────

function esc(s) {
  return String(s ?? '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ─── Boot ─────────────────────────────────────────────────────────────────────

initTheme();
runDetection();
