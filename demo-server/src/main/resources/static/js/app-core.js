// PinVault dashboard — Shared state, HTML escaping and API key handling.
// Classic scripts sharing one global scope, loaded in order by index.html.

let currentConfig = null;
// `X-PinVault-State` of the answer `currentConfig` was loaded from: sent back with a
// full-config save, so the server refuses it (409 stale_config) when another admin
// changed the scope in the meantime instead of writing this tab's copy over theirs.
let currentConfigState = null;
let allApiConfigs = []; // [{id, port, mode, hosts, version}]
let selectedHost = null;
let selectedApiId = null;
let currentSection = null;

// ── HTML escaping (H-02) ─────────────────────────────
// All values that originate from server responses must pass through this
// before being interpolated into innerHTML strings. The connection-history
// and vault-report endpoints accept unauthenticated POSTs, so without
// escaping a client can post a hostname like `<script>...</script>` and
// trigger script execution when the admin loads the dashboard.
function esc(s) {
    if (s === null || s === undefined) return '';
    return String(s).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

// ── API Key Authentication ──────────────────────────
// The admin key lives in sessionStorage: it is gone when the tab is closed,
// and a page opened later in this browser cannot read it. It used to be kept
// in localStorage, where it stayed for good; a copy left there by an earlier
// version of this page is moved over once and deleted.
const API_KEY_STORE = 'pinvault_api_key';
function migrateStoredApiKey() {
    try {
        const old = localStorage.getItem(API_KEY_STORE);
        if (old === null) return;
        if (old && !sessionStorage.getItem(API_KEY_STORE)) sessionStorage.setItem(API_KEY_STORE, old);
        localStorage.removeItem(API_KEY_STORE);
    } catch (_) { /* storage blocked: the key is asked for again */ }
}
migrateStoredApiKey();
function getApiKey() {
    try { return sessionStorage.getItem(API_KEY_STORE) || ''; } catch (_) { return ''; }
}
function setApiKey(key) {
    try { sessionStorage.setItem(API_KEY_STORE, key); } catch (_) { /* asked for again next time */ }
}
function clearApiKey() {
    try { sessionStorage.removeItem(API_KEY_STORE); localStorage.removeItem(API_KEY_STORE); } catch (_) { /* nothing stored */ }
}

// ── Result dialog (a one-time answer shown until it is closed) ───────
// [html] is markup the caller built with esc() for every value. Closing it
// removes the element, so the answer does not stay in the page.
function pvResultDialog(title, html) {
    document.getElementById('pv-result-dialog')?.remove();
    const overlay = document.createElement('div');
    overlay.id = 'pv-result-dialog';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:2000;display:flex;align-items:center;justify-content:center;padding:16px;';
    const box = document.createElement('div');
    box.style.cssText = 'background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;max-width:760px;width:100%;max-height:85vh;overflow:auto;box-shadow:0 10px 40px rgba(0,0,0,.5);';
    const h = document.createElement('div');
    h.textContent = title || '';
    h.style.cssText = 'font-size:15px;font-weight:600;color:#f1f5f9;margin-bottom:12px;';
    box.appendChild(h);
    const body = document.createElement('div');
    body.innerHTML = html;
    box.appendChild(body);
    const row = document.createElement('div');
    row.style.cssText = 'display:flex;justify-content:flex-end;margin-top:16px;';
    const close = document.createElement('button');
    close.id = 'pv-result-dialog-close';
    close.type = 'button';
    close.className = 'btn btn-primary btn-sm';
    close.textContent = (typeof t === 'function' ? t('dialogClose') : '') || 'OK';
    row.appendChild(close);
    box.appendChild(row);
    overlay.appendChild(box);
    const done = () => { overlay.remove(); document.removeEventListener('keydown', onKey); };
    const onKey = (e) => { if (e.key === 'Escape') done(); };
    close.addEventListener('click', done);
    document.addEventListener('keydown', onKey);
    document.body.appendChild(overlay);
    close.focus();
}

// ── In-page input dialog (replaces window.prompt) ───────
// window.prompt() is blocked in embedded/automated browsers (and shows a raw
// "prompt() is not supported" error). This is a theme-matched modal that
// resolves to the entered text, or null when cancelled. Enter submits, Esc or
// a click on the backdrop cancels.
//
// `secret: true` shows a value that is given once (a token, a P12 password):
// read-only, monospace, a Copy button beside it, no Cancel, and neither the
// backdrop nor Esc closes it — only the close button (or Enter), so a stray
// click does not lose a value that cannot be shown again.
function pvInputDialog({ title, message = '', placeholder = '', value = '', type = 'text', okLabel, cancelLabel, secret = false, extra = null } = {}) {
    const label = (k, fallback) => {
        try { return typeof t === 'function' ? t(k) : fallback; } catch (_) { return fallback; }
    };
    return new Promise((resolve) => {
        const existing = document.getElementById('pv-input-dialog');
        if (existing) existing.remove();
        const overlay = document.createElement('div');
        overlay.id = 'pv-input-dialog';
        overlay.setAttribute('role', 'dialog');
        overlay.setAttribute('aria-modal', 'true');
        overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:2000;display:flex;align-items:center;justify-content:center;padding:16px;';
        const box = document.createElement('div');
        box.style.cssText = 'background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;max-width:440px;width:100%;box-shadow:0 10px 40px rgba(0,0,0,.5);';
        const h = document.createElement('div');
        h.id = 'pv-input-dialog-title';
        h.textContent = title || '';
        overlay.setAttribute('aria-labelledby', h.id);
        h.style.cssText = 'font-size:15px;font-weight:600;color:#f1f5f9;margin-bottom:8px;';
        box.appendChild(h);
        if (message) {
            const m = document.createElement('div');
            m.id = 'pv-input-dialog-message';
            m.textContent = message;
            m.style.cssText = 'font-size:12px;color:#94a3b8;margin-bottom:14px;white-space:pre-wrap;word-break:break-word;';
            box.appendChild(m);
        }
        const input = document.createElement('input');
        input.id = 'pv-input-dialog-input';
        input.type = type;
        input.placeholder = placeholder;
        input.value = value;
        input.autocomplete = 'off';
        input.style.cssText = 'width:100%;box-sizing:border-box;background:#0f172a;border:1px solid #334155;border-radius:8px;padding:10px 12px;color:#f1f5f9;font-size:13px;margin-bottom:16px;';
        if (secret) {
            input.readOnly = true;
            input.spellcheck = false;
            input.style.fontFamily = 'ui-monospace,SFMono-Regular,Menlo,monospace';
            input.style.marginBottom = '0';
            input.style.flex = '1';
            input.style.minWidth = '0';
            input.addEventListener('focus', () => input.select());
            const copyRow = document.createElement('div');
            copyRow.style.cssText = 'display:flex;gap:8px;align-items:center;margin-bottom:16px;';
            const copy = document.createElement('button');
            copy.id = 'pv-input-dialog-copy';
            copy.type = 'button';
            copy.textContent = label('copy', 'Kopyala');
            copy.style.cssText = 'padding:10px 14px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#7dd3fc;font-size:13px;cursor:pointer;white-space:nowrap;';
            copy.addEventListener('click', async () => {
                const shown = await pvCopyValue(input);
                copy.textContent = shown ? label('copied', 'Kopyalandı') : label('copyManually', 'Seçili: Ctrl/⌘+C');
                setTimeout(() => { copy.textContent = label('copy', 'Kopyala'); }, 2500);
            });
            copyRow.appendChild(input);
            copyRow.appendChild(copy);
            box.appendChild(copyRow);
        } else {
            box.appendChild(input);
        }
        // Anything the caller wants under the box (a Node it built itself: choices, how-to lines).
        if (extra) { box.style.maxWidth = '560px'; box.appendChild(extra); }
        const row = document.createElement('div');
        row.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;';
        const cancel = document.createElement('button');
        cancel.id = 'pv-input-dialog-cancel';
        cancel.type = 'button';
        cancel.textContent = cancelLabel || label('cancel', 'İptal');
        cancel.style.cssText = 'padding:8px 16px;border:1px solid #334155;border-radius:8px;background:transparent;color:#94a3b8;font-size:13px;cursor:pointer;';
        const ok = document.createElement('button');
        ok.id = 'pv-input-dialog-ok';
        ok.type = 'button';
        ok.textContent = okLabel || label('save', 'Kaydet');
        ok.style.cssText = 'padding:8px 16px;border:1px solid #3b82f6;border-radius:8px;background:#3b82f6;color:#fff;font-size:13px;cursor:pointer;';
        if (!secret) row.appendChild(cancel);
        row.appendChild(ok);
        box.appendChild(row);
        overlay.appendChild(box);
        document.body.appendChild(overlay);
        input.focus();
        if (secret) input.select();

        let done = false;
        const close = (val) => {
            if (done) return;
            done = true;
            document.removeEventListener('keydown', onKey, true);
            overlay.remove();
            resolve(val);
        };
        const onKey = (e) => {
            if (e.key === 'Enter') { e.preventDefault(); close(input.value); }
            else if (e.key === 'Escape' && !secret) { e.preventDefault(); close(null); }
        };
        ok.addEventListener('click', () => close(input.value));
        cancel.addEventListener('click', () => close(null));
        if (!secret) overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) close(null); });
        document.addEventListener('keydown', onKey, true);
    });
}

/**
 * Copies the value of [input] to the clipboard. The Clipboard API exists only
 * in a secure context (https or localhost): a panel opened at http://<LAN IP>
 * has none, so the field is selected and the browser's own copy command is
 * used. Returns false when neither worked — the value is then left selected
 * for Ctrl/⌘+C.
 */
async function pvCopyValue(input) {
    const value = input.value;
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(value);
            return true;
        }
    } catch (_) { /* falls through to the selection */ }
    input.focus();
    input.select();
    input.setSelectionRange(0, value.length);
    try { return document.execCommand('copy'); } catch (_) { return false; }
}

/**
 * A value shown once (a token, a code): on screen until closed, with a Copy
 * button. Also tries to put it on the clipboard right away, quietly.
 */
async function pvShowSecret(title, message, value) {
    try { if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(value); } catch (_) { /* the button is there */ }
    return pvInputDialog({ title, message, value, secret: true, okLabel: (typeof t === 'function' ? t('dialogClose') : '') || 'OK' });
}

/**
 * Authenticated fetch wrapper — adds the X-API-Key header and handles the
 * answers any admin write may get from the governance features:
 *
 *  - 401/403 → asks for a key and retries once. Background refreshes pass
 *    `{ quiet: true }` and never open a dialog.
 *  - 202 `{pendingApproval}` → the change was NOT applied; it waits for
 *    another admin (PIN_CHANGE_APPROVALS). See notePendingApproval().
 *  - 422 `{liveCheck}` → the live certificate gate refused the pins. The
 *    failing hosts are shown and, when the server allows an override, a
 *    reason is asked for and the request resent once with
 *    `liveCheckOverride=<reason>`. The response is marked `liveCheckHandled`
 *    so callers do not report the same failure again.
 *  - `X-PinVault-Live-Check: warn` → stored, but the gate flagged it.
 *
 * 409/422 never prompt for a key: they are answers, not auth failures.
 */
async function apiFetch(url, options = {}) {
    const { quiet = false, liveCheckRetry = false, background = false, ...init } = options;
    // A request the user waits for shows the bar at the top of the page
    // (background refreshes, such as the host list's status probes, do not).
    if (!background) return withLoadingBar(() => apiFetchNow(url, init, quiet, liveCheckRetry));
    return apiFetchNow(url, init, quiet, liveCheckRetry);
}

async function apiFetchNow(url, init, quiet, liveCheckRetry) {
    const key = getApiKey();
    // X-PinVault-Admin: a header no cross-site form can add. The server refuses
    // admin writes that are neither JSON nor marked like this (CSRF).
    init.headers = { ...init.headers, 'X-PinVault-Admin': '1' };
    if (key) {
        init.headers = { ...init.headers, 'X-API-Key': key };
    }
    // Host-scoped endpoint'lere (/api/v1/hosts/...) seçili Config API'yi
    // `?configApiId=<id>` olarak ekle — yoksa management server `default-tls`
    // varsayılanına düşer ve yanlış scope'un verisini gösterir.
    if (url.startsWith('/api/v1/hosts/')
        && typeof selectedApiId === 'string' && selectedApiId
        && !url.includes('configApiId=')) {
        const sep = url.includes('?') ? '&' : '?';
        url = url + sep + 'configApiId=' + encodeURIComponent(selectedApiId);
    }
    let resp = await fetch(url, init);
    if ((resp.status === 401 || resp.status === 403) && !quiet) {
        const newKey = await pvInputDialog({
            title: t('apiKeyDialogTitle'),
            message: t('apiKeyDialogMessage'),
            placeholder: 'X-API-Key',
            type: 'password',
        });
        if (newKey) {
            setApiKey(newKey);
            init.headers = { ...init.headers, 'X-API-Key': newKey };
            resp = await fetch(url, init);
            // Another key may belong to another admin: refresh the chip.
            loadAdminIdentity();
        }
    }
    return handleGovernanceResponse(url, init, resp, { quiet, liveCheckRetry });
}

// ── Waiting, made visible ────────────────────────────
//
// A thin bar runs along the top of the page while a request the user waits
// for is open longer than LOADING_BAR_DELAY_MS (quick answers do not flash it).
const LOADING_BAR_DELAY_MS = 250;
let _loadingCount = 0;
let _loadingTimer = null;

async function withLoadingBar(run) {
    if (_loadingCount++ === 0) {
        _loadingTimer = setTimeout(() => document.body.classList.add('pv-loading'), LOADING_BAR_DELAY_MS);
    }
    try {
        return await run();
    } finally {
        if (--_loadingCount === 0) {
            clearTimeout(_loadingTimer);
            document.body.classList.remove('pv-loading');
        }
    }
}

/**
 * Runs [tasks] (functions returning promises) with at most [limit] at a time.
 * Background probes go through this: the browser opens only six connections
 * to one server over HTTP/1.1, and two probes per host (status + a live TLS
 * check that may wait seconds on an unreachable host) used to take all six,
 * so the request of the tab the user had just opened waited behind them.
 */
async function runLimited(tasks, limit) {
    let next = 0;
    const worker = async () => {
        while (next < tasks.length) {
            const task = tasks[next++];
            try { await task(); } catch (_) { /* each task reports its own failure */ }
        }
    };
    await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
}

/**
 * Where a section draws itself: inside a Config API's tab area when one is
 * open (its header and tab bar stay put), else the whole content pane.
 * Read once at the start of a render and written to after every await: when
 * the user opens another tab meanwhile, the old area is gone from the page and
 * a late answer lands nowhere instead of over the new tab.
 */
function sectionTarget() {
    // A section opened from the side menu (currentSection set) owns the whole
    // pane, even while the Config API page it replaces is still on screen.
    const tab = currentSection ? null : document.getElementById('config-api-tab-content');
    return tab || document.getElementById('content');
}

/**
 * The element a click started, kept busy until its handler's promise settles:
 * repeat clicks are ignored at once, and after a moment the element shows it
 * is working (spinner, disabled) unless a dialog is waiting for the user.
 */
const BUSY_SHOW_DELAY_MS = 200;
const BUSY_MAX_MS = 120000;
function isBusy(el) { return el.dataset.pvBusy === '1'; }
function markBusyUntil(el, promise) {
    el.dataset.pvBusy = '1';
    const dialogOpen = () => !!document.querySelector('#pv-input-dialog, #pv-result-dialog, [role="dialog"][aria-modal="true"]');
    const show = () => {
        if (el.dataset.pvBusy !== '1') return;
        const visible = !dialogOpen();
        el.classList.toggle('is-busy', visible);
        el.setAttribute('aria-busy', visible ? 'true' : 'false');
    };
    const poll = setInterval(show, BUSY_SHOW_DELAY_MS);
    const done = () => {
        clearInterval(poll);
        clearTimeout(cap);
        delete el.dataset.pvBusy;
        el.classList.remove('is-busy');
        el.removeAttribute('aria-busy');
    };
    const cap = setTimeout(done, BUSY_MAX_MS);
    Promise.resolve(promise).then(done, done);
}

async function handleGovernanceResponse(url, init, resp, ctx) {
    const method = String(init.method || 'GET').toUpperCase();
    if (method === 'GET' || method === 'HEAD') return resp;
    if (resp.status === 202) {
        const body = await resp.clone().json().catch(() => null);
        if (body && body.pendingApproval) notePendingApproval(body);
        return resp;
    }
    if (resp.status === 422) {
        const body = await resp.clone().json().catch(() => null);
        if (body && body.liveCheck) {
            const failures = liveCheckFailureLines(body.liveCheck);
            if (body.overridable && !ctx.liveCheckRetry) {
                const reason = await pvInputDialog({
                    title: t('liveCheckFailedHeader'),
                    message: '• ' + failures.join('\n• ') + '\n\n' + t('liveCheckOverrideHint'),
                    placeholder: t('liveCheckReasonPlaceholder'),
                });
                if (reason && reason.trim()) {
                    const sep = url.includes('?') ? '&' : '?';
                    return apiFetch(`${url}${sep}liveCheckOverride=${encodeURIComponent(reason.trim())}`,
                        { ...init, quiet: ctx.quiet, liveCheckRetry: true });
                }
            }
            toast(t('liveCheckBlocked', failures.join(' · ')), 'error', 8000);
            resp.liveCheckHandled = true;
        }
        return resp;
    }
    if (resp.ok && (resp.headers.get('X-PinVault-Live-Check') || '').toLowerCase() === 'warn') {
        toast(t('liveCheckWarnSaved'), 'warning', 8000);
    }
    return resp;
}
