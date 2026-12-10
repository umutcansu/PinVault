// PinVault dashboard — Vault files of a Config API.
// Classic scripts sharing one global scope, loaded in order by index.html.

// ── Vault Files — scoped to a Config API ────────────
//
// V2: every vault file belongs to one Config API. The UI lives inside the
// Config API detail page as a "Vault" tab; there is no longer a global
// "Vault Files" sidebar entry. All HTTP endpoints are scope-aware:
//   /api/v1/config-apis/{configApiId}/vault/...

// Status filter state for distribution history (null = all)
window.__vaultStatusFilter = window.__vaultStatusFilter || null;
function setVaultStatusFilter(apiId, f) {
  window.__vaultStatusFilter = (window.__vaultStatusFilter === f) ? null : f;
  setConfigApiTab('vault', apiId);
}

/** Render the "Vault" tab inside a Config API detail page. */
async function renderApiVaultTab(apiId) {
  const content = sectionTarget();
  content.innerHTML = `<div class="loading">${t('loading')}</div>`;
  const locale = lang === 'tr' ? 'tr-TR' : 'en-US';

  // V2: all vault admin paths live under /api/v1/config-apis/{id}/vault/...
  const base = `/api/v1/config-apis/${encodeURIComponent(apiId)}/vault`;

  try {
    const [filesRes, statsRes, distRes, aliasRes] = await Promise.all([
      apiFetch(base),
      apiFetch(`${base}/stats`),
      apiFetch(`${base}/distributions`),
      apiFetch(vaultAliasBase(apiId), { quiet: true }).catch(() => null)
    ]);
    // Defansif: 401/403 dönerse response bir error object olur; array beklendiği için .map() patlar.
    if (!filesRes.ok || !distRes.ok) {
      content.innerHTML = `<div class="card"><div class="empty-msg">${t('vaultAuthError', filesRes.status)}</div></div>`;
      return;
    }
    const files = await filesRes.json();
    const stats = await statsRes.json();
    const dists = await distRes.json();
    const aliasList = aliasRes && aliasRes.ok ? await aliasRes.json().catch(() => []) : [];
    const aliases = Array.isArray(aliasList) ? aliasList : [];
    if (!Array.isArray(files) || !Array.isArray(dists)) {
      content.innerHTML = `<div class="card"><div class="empty-msg">${t('vaultUnexpectedResponse', esc(JSON.stringify(files).slice(0, 120)))}</div></div>`;
      return;
    }

    const filesPagKey = 'vault-files-' + apiId;
    const filesPagInfo = pagSlice(files, filesPagKey);
    const fileRows = files.length === 0
      ? `<tr><td colspan="7" class="empty-msg">${t('vaultNoFiles')}</td></tr>`
      : filesPagInfo.slice.map((f, i) => {
          const policyColor =
              f.access_policy === 'public'     ? '#f59e0b' :
              f.access_policy === 'api_key'    ? '#8b5cf6' :
              f.access_policy === 'token_mtls' ? '#06b6d4' : '#22c55e';
          const encIcon =
              f.encryption === 'user_auth'  ? '🔑' :
              f.encryption === 'end_to_end' ? '🔒' :
              f.encryption === 'at_rest'    ? '🔐' : '·';
          return `<tr class="${filesPagInfo.page === 0 && i === 0 ? 'row-latest' : ''}" style="cursor:pointer" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(f.key)}">
            <td><span style="font-weight:700;color:#7dd3fc">${esc(f.key)}</span>${f.panel_editable === 'true' ? ` <span title="${esc(t('vaultEditableBadge'))}" style="color:#a78bfa">✎</span>` : ''}${f.label ? `<div style="color:#94a3b8;font-size:11px">${esc(f.label)}</div>` : ''}</td>
            <td>v${f.version}</td>
            <td>${formatBytes(f.size || 0)}</td>
            <td><span style="background:${policyColor};color:#fff;padding:2px 8px;border-radius:10px;font-size:10px">${esc(f.access_policy || 'token')}</span></td>
            <td style="font-size:12px">${encIcon} ${esc(f.encryption || 'plain')}</td>
            <td>${vaultExpiryBadge(f.expires_at)}</td>
            <td><span style="cursor:pointer;color:#ef4444;font-size:11px" data-action="deleteVaultFile" data-arg0="${esc(apiId)}" data-arg1="${esc(f.key)}" data-stop="1">&#x2715;</span></td>
          </tr>`;
        }).join('');
    const filesPagNav = filesPagInfo ? pagControls(filesPagKey, filesPagInfo, '_reloadVaultTab_' + apiId.replace(/[^a-zA-Z0-9]/g,'_')) : '';

    // Apply status filter (if active) and show up to 200 rows.
    const activeFilter = window.__vaultStatusFilter;
    const filteredDists = activeFilter
      ? dists.filter(d => activeFilter === 'failed'
          ? d.status === 'failed'
          : (d.status === 'downloaded' || d.status === 'cached'))
      : dists;

    const distPagKey = 'vault-dist-' + apiId + (activeFilter || '');
    const distPagInfo = pagSlice(filteredDists, distPagKey);
    const distRows = filteredDists.length === 0
      ? `<tr><td colspan="8" class="empty-msg">${t('vaultNoDistHistory')}</td></tr>`
      : distPagInfo.slice.map((d, i) => {
          const ok = d.status === 'downloaded' || d.status === 'cached';
          const _ss = vaultStatusStyle(d.status);
          const statusIcon = _ss.icon;
          const statusColor = _ss.color;
          const device = d.deviceManufacturer ? `📱 ${esc(d.deviceManufacturer)} ${esc(d.deviceModel || '')}` : esc(d.deviceId);
          // Başarısızlık nedeni — HTTP kodu, decrypt fail, network, vs. Uzun
          // string'lere title attribute'le tooltip olarak tam hali verilir.
          const reasonCell = d.failureReason
              ? `<span style="color:#f87171;font-family:monospace;font-size:11px" title="${esc((d.failureReason+'').slice(0,300))}">${esc((d.failureReason+'').slice(0,80))}${(d.failureReason+'').length > 80 ? '…' : ''}</span>`
              : (ok ? '<span style="color:#475569">—</span>' : '<span style="color:#64748b;font-style:italic">reason yok</span>');
          // Auth method rozeti: cihazın hangi yetkilendirmeyle fetch ettiği.
          const authIcon = d.authMethod === 'public' ? '⚡' : d.authMethod === 'token' ? '🔒' : d.authMethod === 'token_mtls' ? '🔐' : d.authMethod === 'api_key' ? '🔑' : '—';
          const authColor = d.authMethod === 'public' ? '#f59e0b' : d.authMethod === 'token' ? '#22c55e' : d.authMethod === 'token_mtls' ? '#06b6d4' : d.authMethod === 'api_key' ? '#8b5cf6' : '#475569';
          const authCell = d.authMethod
              ? `<span style="background:${authColor};color:#fff;padding:2px 8px;border-radius:10px;font-size:10px;font-weight:600" title="${esc(d.authMethod)}">${authIcon} ${esc(d.authMethod)}</span>`
              : '<span style="color:#475569">—</span>';
          return `<tr class="${distPagInfo.page === 0 && i === 0 ? 'row-latest' : ''}">
            <td style="font-weight:600;color:#7dd3fc;cursor:pointer" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(d.vaultKey)}">${esc(d.vaultKey)}</td>
            <td>v${d.version}</td>
            <td><span class="source-badge android-src" style="cursor:pointer" data-action="showDeviceDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(d.deviceId)}">${device}</span></td>
            <td style="color:${statusColor};font-weight:600">${statusIcon} ${esc(d.status)}</td>
            <td>${authCell}</td>
            <td>${reasonCell}</td>
            <td style="color:#64748b;font-size:11px">${esc(d.enrollmentLabel) || '—'}</td>
            <td style="color:#64748b;font-size:11px">${new Date(d.timestamp).toLocaleString(locale)}</td>
          </tr>`;
        }).join('');
    // Sayfa değişince tüm tab'ı yeniden render etmek yerine bu konumu yeniden
    // çağır — aktif filter + apiId state zaten scope dışında tutuluyor.
    window['_reloadVaultTab_' + apiId.replace(/[^a-zA-Z0-9]/g,'_')] = () => setConfigApiTab('vault', apiId);
    const distPagNav = distPagInfo ? pagControls(distPagKey, distPagInfo, '_reloadVaultTab_' + apiId.replace(/[^a-zA-Z0-9]/g,'_')) : '';

    content.innerHTML = `
      <div class="section-header">
        <div>
          <div class="section-title-main">${t('vaultTitle')}</div>
          <div class="section-sub">${t('vaultSub')}</div>
        </div>
        <span style="cursor:pointer;color:#60a5fa;font-size:18px" data-action="setConfigApiTab" data-arg0="vault" data-arg1="${esc(apiId)}">&#x21bb;</span>
      </div>

      <div class="stats">
        <div class="card"><div class="stat-value" style="color:#60a5fa">${files.length}</div><div class="stat-label">${t('vaultUniqueKeys')}</div></div>
        <div class="card"><div class="stat-value" style="color:#f59e0b">${stats.uniqueDevices || 0}</div><div class="stat-label">${t('vaultUniqueDevices')}</div></div>
        <div class="card" style="cursor:pointer;${activeFilter === 'downloaded' ? 'outline:2px solid #22c55e;' : ''}" data-action="setVaultStatusFilter" data-arg0="${esc(apiId)}" data-arg1="downloaded" title="${t('vaultSucceeded')}">
          <div class="stat-value" style="color:#22c55e">${(stats.totalDistributions || 0) - (stats.failed || 0)}</div>
          <div class="stat-label">${t('vaultSucceeded')}</div>
        </div>
        <div class="card" style="cursor:pointer;${activeFilter === 'failed' ? 'outline:2px solid #ef4444;' : ''}" data-action="setVaultStatusFilter" data-arg0="${esc(apiId)}" data-arg1="failed" title="${t('vaultFailed')}">
          <div class="stat-value" style="color:#ef4444">${stats.failed || 0}</div>
          <div class="stat-label">${t('vaultFailed')}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-title" style="margin:0 0 12px 0">${t('vaultUploadTitle')}</div>
        <div style="display:flex;gap:6px;margin-bottom:14px">
          <button type="button" class="btn btn-primary" id="vault-tab-file" style="padding:5px 16px;font-size:12px" data-action="setVaultUploadMode" data-arg0="file">${t('vaultUploadFileLabel')}</button>
          <button type="button" class="btn btn-secondary" id="vault-tab-text" style="padding:5px 16px;font-size:12px" data-action="setVaultUploadMode" data-arg0="text">${t('vaultUploadTextLabel')}</button>
        </div>
        <form data-action-submit="uploadVaultFile" data-arg0="${esc(apiId)}">
          <div class="form-group" id="vault-text-group" style="margin:0 0 12px 0;display:none">
            <label class="form-label">${t('vaultUploadTextLabel')}</label>
            <div style="color:#64748b;font-size:11px;margin-bottom:6px;line-height:1.4">${t('vaultUploadTextHint')}</div>
            <div id="vault-upload-text" class="vault-cm vault-cm-upload"></div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:6px">
              <div id="vault-upload-status" class="vault-edit-status" style="margin:0;flex:1"></div>
              <button type="button" class="btn btn-secondary" id="vault-upload-format" style="display:none;padding:4px 12px;font-size:12px" data-action="formatVaultUpload">${t('vaultEditFormat')}</button>
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap">
            <div class="form-group" style="margin:0">
              <label class="form-label">${t('vaultKey')}</label>
              <input type="text" id="vault-upload-key" placeholder="${t('vaultKeyPlaceholder')}" required class="form-input" style="width:180px"/>
            </div>
            <div class="form-group" id="vault-file-group" style="margin:0">
              <label class="form-label">${t('vaultUploadFileLabel')}</label>
              <input type="file" id="vault-upload-file" style="color:#94a3b8;font-size:12px"/>
            </div>
            <div class="form-group" style="margin:0">
              <label class="form-label">${t('policyLabel')}</label>
              <select id="vault-upload-policy" class="form-input" style="width:150px">
                <option value="token" selected>${t('policyTokenOpt')}</option>
                <option value="token_mtls">${t('policyTokenMtlsOpt')}</option>
                <option value="public">${t('policyPublicOpt')}</option>
                <option value="api_key">${t('policyApiKeyOpt')}</option>
              </select>
              <!-- api_key cihazdan kullanılamaz; operatör seçmeden önce görsün. -->
              <div id="vault-upload-policy-warn" style="color:#f59e0b;font-size:11px;max-width:340px;margin-top:4px">${t('policyApiKeyWarn')}</div>
            </div>
            <div class="form-group" style="margin:0">
              <label class="form-label">${t('encryptionLabel')}</label>
              <select id="vault-upload-encryption" class="form-input" style="min-width:130px" data-action-change="updateEncDesc" data-event="1">
                <option value="plain" selected>plain</option>
                <option value="at_rest">at_rest</option>
                <option value="end_to_end">end_to_end</option>
                <option value="user_auth">${t('encUserAuthOpt')}</option>
              </select>
            </div>
            <div class="form-group" style="margin:0">
              <label class="form-label">${t('vaultExpiry')}</label>
              <input type="date" id="vault-upload-expires" class="form-input" style="width:150px" title="${esc(t('vaultExpiryHint'))}"/>
            </div>
            <button type="submit" class="btn btn-primary">${t('vaultUploadBtn')}</button>
          </div>
          <div id="vault-enc-desc" style="margin-top:10px;color:#94a3b8;font-size:12px;line-height:1.4">${t('encDescPlain')}</div>
        </form>
      </div>

      <div class="card">
        <div class="card-title">${t('vaultUniqueKeys')} (${files.length})</div>
        <table class="data-table">
          <thead><tr><th>${t('vaultKey')}</th><th>${t('vaultVersion')}</th><th>${t('vaultSize')}</th><th>Policy</th><th>Encryption</th><th>${t('vaultExpiry')}</th><th></th></tr></thead>
          <tbody>${fileRows}</tbody>
        </table>${filesPagNav}
      </div>

      ${renderVaultAliasCard(apiId, aliases, files)}

      <div class="card">
        <div class="card-title" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <span>${t('vaultDistTitle')} (${filteredDists.length}${activeFilter ? ` / ${dists.length}` : ''})</span>
          ${activeFilter ? `<span style="background:${activeFilter === 'failed' ? '#ef4444' : '#22c55e'};color:#fff;padding:2px 10px;border-radius:12px;font-size:11px;cursor:pointer" data-action="setVaultStatusFilter" data-arg0="${esc(apiId)}" data-arg1="${esc(activeFilter)}" title="${t('filterRemove')}">${activeFilter === 'failed' ? '✗ ' + t('vaultFailed') : '✓ ' + t('vaultSucceeded')} ✕</span>` : ''}
        </div>
        <table class="data-table">
          <thead><tr><th>${t('vaultKey')}</th><th>${t('vaultVersion')}</th><th>${t('vaultDevice')}</th><th>${t('vaultStatus')}</th><th>${t('thAuth')}</th><th>${t('vaultReason')}</th><th>${t('vaultLabel')}</th><th>${t('vaultTimestamp')}</th></tr></thead>
          <tbody>${distRows}</tbody>
        </table>${distPagNav}
      </div>`;
  } catch (e) {
    content.innerHTML = `<div class="card"><div class="empty-msg">${t('error')}: ${esc(e.message)}</div></div>`;
  }
}

/** Shared URL builder for scoped vault admin endpoints. */
function vaultBase(apiId) {
  return `/api/v1/config-apis/${encodeURIComponent(apiId)}/vault`;
}

function vaultAliasBase(apiId) {
  return `/api/v1/config-apis/${encodeURIComponent(apiId)}/vault-aliases`;
}

/** The message of a refused request, or [fallback]. */
async function vaultErrorText(res, fallback) {
  const err = await res.json().catch(() => null);
  return (err && (err.message || err.error)) || fallback;
}

// ── Aliases: a second name a file is fetched under ────────────────
//
// The app asks for the alias; which file answers is chosen here and can be
// changed without an app update. The alias has a version of its own that rises
// with every change of target and with every new version of the file.

function vaultFileOptions(files, selected) {
  return files.map(f => `<option value="${esc(f.key)}" ${f.key === selected ? 'selected' : ''}>${esc(f.key)}${f.label ? ' — ' + esc(f.label) : ''} (v${f.version})</option>`).join('');
}

function renderVaultAliasCard(apiId, aliases, files) {
  const rows = aliases.length === 0
    ? `<tr><td colspan="5" class="empty-msg">${t('vaultAliasNone')}</td></tr>`
    : aliases.map(a => `<tr data-alias="${esc(a.alias)}" style="cursor:pointer" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(a.alias)}">
        <td style="font-weight:700;color:#c4b5fd">${esc(a.alias)}</td>
        <td>${a.target_exists
            ? `<span style="color:#7dd3fc">${esc(a.target)}</span> <span style="color:#64748b;font-size:11px">v${a.target_version}</span>`
            : `<span style="color:#ef4444" title="${esc(t('vaultAliasTargetGoneHint'))}">✗ ${esc(a.target)} — ${t('vaultAliasTargetGone')}</span>`}</td>
        <td>v${a.version}</td>
        <td style="font-size:12px">${esc(a.target_exists ? a.access_policy + ' · ' + a.encryption : '—')}</td>
        <td><span style="cursor:pointer;color:#ef4444;font-size:11px" data-action="deleteVaultAlias" data-arg0="${esc(apiId)}" data-arg1="${esc(a.alias)}" data-stop="1">&#x2715;</span></td>
      </tr>`).join('');
  const form = files.length === 0
    ? `<div style="color:#64748b;font-size:12px">${t('vaultAliasNeedsFile')}</div>`
    : `<form data-action-submit="addVaultAlias" data-arg0="${esc(apiId)}" style="display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-bottom:12px">
        <div class="form-group" style="margin:0">
          <label class="form-label">${t('vaultAliasName')}</label>
          <input type="text" id="vault-alias-name" placeholder="current-model" required class="form-input" style="width:180px"/>
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">${t('vaultAliasTarget')}</label>
          <select id="vault-alias-target" class="form-input" style="min-width:220px">${vaultFileOptions(files)}</select>
        </div>
        <button type="submit" class="btn btn-primary" id="vault-alias-add">${t('vaultAliasAdd')}</button>
      </form>`;
  return `<div class="card" id="vault-alias-card">
      <div class="card-title">${t('vaultAliasTitle')} (${aliases.length})</div>
      <div style="color:#94a3b8;font-size:12px;margin-bottom:10px;line-height:1.4">${t('vaultAliasHint')}</div>
      ${form}
      <table class="data-table">
        <thead><tr><th>${t('vaultAliasName')}</th><th>${t('vaultAliasTarget')}</th><th>${t('vaultVersion')}</th><th>Policy</th><th></th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
}

/** PUT …/vault-aliases/{alias}: true when it was written (false: refused, or waiting for a second admin). */
async function putVaultAlias(apiId, alias, target) {
  const res = await apiFetch(`${vaultAliasBase(apiId)}/${encodeURIComponent(alias)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target })
  });
  if (res.status === 202) return false; // waits for a second admin; apiFetch said so
  if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error', 6000); return false; }
  const data = await res.json();
  toast(t('vaultAliasSaved', data.alias, data.target, data.version), 'success');
  return true;
}

async function addVaultAlias(e, apiId) {
  e.preventDefault();
  const alias = document.getElementById('vault-alias-name').value.trim();
  const target = document.getElementById('vault-alias-target').value;
  if (!alias || !target) return;
  try {
    if (await putVaultAlias(apiId, alias, target)) setConfigApiTab('vault', apiId);
  } catch (err) { toast(err.message, 'error'); }
}

async function retargetVaultAlias(apiId, alias) {
  const target = document.getElementById('vault-alias-retarget')?.value;
  if (!target) return;
  try {
    if (await putVaultAlias(apiId, alias, target)) showVaultFileDetail(apiId, alias);
  } catch (err) { toast(err.message, 'error'); }
}

async function deleteVaultAlias(apiId, alias) {
  if (!confirm(t('vaultAliasDeleteConfirm', alias))) return;
  try {
    const res = await apiFetch(`${vaultAliasBase(apiId)}/${encodeURIComponent(alias)}`, { method: 'DELETE' });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error'); return; }
    toast(t('vaultAliasDeleted', alias), 'success');
    setConfigApiTab('vault', apiId);
  } catch (err) { toast(err.message, 'error'); }
}

// ── Stored versions: go back to an earlier one ────────────────────

/** The versions the server still keeps, newest first; every one but the current can be brought back. */
function renderVaultStoredVersions(apiId, key, versions, editable, locale) {
  const current = (versions.find(v => v.current) || {}).version || 0;
  const rows = versions.length === 0
    ? `<tr><td colspan="5" class="empty-msg">${t('vaultStoredNone')}</td></tr>`
    : versions.map(v => `<tr data-stored-version="${v.version}" class="${v.current ? 'row-latest' : ''}">
        <td style="font-weight:700;color:#a78bfa">v${v.version}${v.current ? ` <span style="color:#22c55e;font-size:11px;font-weight:600">${t('vaultStoredCurrent')}</span>` : ''}</td>
        <td style="color:#64748b;font-size:11px">${esc(new Date(v.created_at).toLocaleString(locale))}</td>
        <td>${formatBytes(v.size || 0)}</td>
        <td style="font-size:11px;color:#94a3b8">${v.restored_from ? esc(t('vaultStoredRestoredFrom', v.restored_from)) + ' · ' : ''}<span class="mono" title="SHA-256">${esc(v.sha256 ? v.sha256.slice(0, 12) + '…' : '—')}</span></td>
        <td style="white-space:nowrap">${v.current ? '' : `
          ${editable ? `<span style="cursor:pointer;color:#60a5fa;font-size:11px;margin-right:12px" data-action="viewVaultVersion" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}" data-arg2="${v.version}">${t('vaultStoredView')}</span>` : ''}
          <span style="cursor:pointer;color:#f59e0b;font-size:11px" data-action="restoreVaultVersion" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}" data-arg2="${v.version}" data-arg3="${current}">${t('vaultStoredRestore')}</span>`}</td>
      </tr>`).join('');
  return `<div class="card" id="vault-stored-versions">
      <div class="card-title">${t('vaultStoredTitle')} (${versions.length})</div>
      <div style="color:#94a3b8;font-size:12px;margin-bottom:10px;line-height:1.4">${t('vaultStoredHint')}</div>
      <table class="data-table">
        <thead><tr><th>${t('vaultVersion')}</th><th>${t('vaultStoredSaved')}</th><th>${t('vaultSize')}</th><th>${t('vaultStoredContent')}</th><th></th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
}

/** Shows an earlier version's text (only for a file open to the dashboard; the server audits the read). */
async function viewVaultVersion(apiId, key, version) {
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}/versions/${encodeURIComponent(version)}/content`, { quiet: true });
    if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error', 6000); return; }
    const data = await res.json();
    pvResultDialog(t('vaultStoredViewTitle', key, data.version), '<div id="vault-version-text" class="vault-cm vault-cm-view"></div>');
    vaultMountEditor(document.getElementById('vault-version-text'), data.text, vaultTextKind(key, data.text), true);
  } catch (err) { toast(err.message, 'error'); }
}

/** Brings an earlier version's content back as the file's next version. */
async function restoreVaultVersion(apiId, key, version, current) {
  if (!confirm(t('vaultStoredRestoreConfirm', key, version, Number(current) + 1))) return;
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}/versions/${encodeURIComponent(version)}/restore?ifVersion=${encodeURIComponent(current)}`, { method: 'POST' });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (res.status === 409) {
      const err = await res.json().catch(() => null);
      toast(err && err.error === 'version_conflict' ? t('vaultStoredRestoreConflict', err.currentVersion) : t('vaultStoredUnreadable', version), 'error', 8000);
      return;
    }
    if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error', 6000); return; }
    const data = await res.json();
    toast(t('vaultStoredRestored', key, version, data.version), 'success');
    showVaultFileDetail(apiId, key);
  } catch (err) { toast(err.message, 'error'); }
}

// ── A file's name, description and the dashboard's editor ─────────

/**
 * Saves the label, the description and whether the dashboard may open the
 * content. It is the policy request with the file's current policy, so the
 * same approval covers it.
 */
async function saveVaultFileInfo(apiId, key, policy, encryption) {
  const body = {
    access_policy: policy, encryption,
    label: document.getElementById('vault-info-label')?.value || '',
    description: document.getElementById('vault-info-description')?.value || '',
    panel_editable: !!document.getElementById('vault-info-editable')?.checked
  };
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (!res.ok) { toast(await vaultErrorText(res, t('policySaveError')), 'error', 6000); return; }
    toast(t('vaultInfoSaved'), 'success');
    showVaultFileDetail(apiId, key);
  } catch (err) { toast(err.message, 'error'); }
}

// ── Text editor ─────────────────────────────────────────
// CodeMirror 5 (MIT), kept in static/vendor/codemirror: the dashboard loads no
// script from anywhere else. The text never passes through a <textarea>, whose
// value turns CRLF into LF: the file is saved with the line ends it had.

let vaultEditorCm = null;
let vaultEditorKind = '';

/** 'json' | 'xml' | '' — from the name, else from how the text starts. */
function vaultTextKind(key, text) {
  const name = String(key || '').toLowerCase();
  if (/\.(json|geojson|webmanifest)$/.test(name)) return 'json';
  if (/\.(xml|plist|svg|xsd|xsl)$/.test(name)) return 'xml';
  const head = String(text || '').replace(/^﻿/, '').trimStart();
  if (head.startsWith('{') || head.startsWith('[')) return 'json';
  if (head.startsWith('<') && !/^<(!doctype\s+html|html)/i.test(head)) return 'xml';
  return '';
}

/** null when the text is well-formed for its kind, else where it breaks ({line, column}, either may be missing). */
function vaultTextProblem(kind, text) {
  const body = String(text).replace(/^﻿/, '');
  if (kind === 'json') {
    try { JSON.parse(body); return null; } catch (e) {
      const said = String(e.message);
      const lc = said.match(/line (\d+) column (\d+)/);
      if (lc) return { line: Number(lc[1]), column: Number(lc[2]) };
      const pos = said.match(/position (\d+)/);
      if (!pos) return {};
      const before = body.slice(0, Number(pos[1])).split(/\r\n|\n|\r/);
      return { line: before.length, column: before[before.length - 1].length + 1 };
    }
  }
  if (kind === 'xml') {
    const err = new DOMParser().parseFromString(body, 'application/xml').getElementsByTagName('parsererror')[0];
    if (!err) return null;
    const lc = err.textContent.match(/line (\d+) at column (\d+)/i) || err.textContent.match(/Line Number (\d+), Column (\d+)/i);
    return lc ? { line: Number(lc[1]), column: Number(lc[2]) } : {};
  }
  return null;
}

/**
 * Re-indents JSON without reading its values: every token is written back as
 * it was typed. JSON.parse + JSON.stringify would round a long number
 * (12345678901234567890 becomes ...567000) and drop a repeated name.
 */
function vaultFormatJson(text, eol) {
  let out = '', depth = 0, inString = false, escaped = false;
  const line = () => eol + '  '.repeat(depth);
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false; else if (ch === '\\') escaped = true; else if (ch === '"') inString = false;
    } else if (ch === '"') { inString = true; out += ch; }
    else if (ch === '{' || ch === '[') {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      const close = ch === '{' ? '}' : ']';
      if (text[j] === close) { out += ch + close; i = j; } else { depth++; out += ch + line(); }
    }
    else if (ch === '}' || ch === ']') { depth = Math.max(0, depth - 1); out += line() + ch; }
    else if (ch === ',') out += ',' + line();
    else if (ch === ':') out += ': ';
    else if (!/\s/.test(ch)) out += ch;
  }
  return out;
}

function vaultCmMode(kind) {
  return kind === 'json' ? { name: 'javascript', json: true } : kind === 'xml' ? 'xml' : null;
}

/** Puts an editor (or a read-only view) of [text] into [host]. Returns the CodeMirror, or null when it is not loaded. */
function vaultMountEditor(host, text, kind, readOnly) {
  host.textContent = '';
  if (typeof CodeMirror !== 'function') {
    // The vendored script did not load: a plain box still edits the text.
    const area = document.createElement('textarea');
    area.className = 'form-input';
    area.rows = 14; area.spellcheck = false; area.readOnly = !!readOnly;
    area.style.cssText = 'width:100%;resize:vertical;font-family:ui-monospace,Menlo,monospace;font-size:12px';
    area.value = text;
    host.appendChild(area);
    return null;
  }
  // A file whose line ends are all CRLF keeps them; in any other, a stray CR stays a character (shown as a red dot).
  const crlfOnly = text.includes('\r\n') && !/\r(?!\n)|(^|[^\r])\n/.test(text);
  return CodeMirror(host, {
    value: text,
    mode: vaultCmMode(kind),
    theme: 'pinvault',
    lineSeparator: crlfOnly ? '\r\n' : '\n',
    lineNumbers: true,
    lineWrapping: true,
    matchBrackets: true,
    indentUnit: 2,
    tabSize: 2,
    readOnly: !!readOnly,
    viewportMargin: readOnly ? Infinity : 10,
    extraKeys: { Tab: cm => cm.somethingSelected() ? cm.indentSelection('add') : cm.replaceSelection('  ', 'end') }
  });
}

function vaultEditorText() {
  if (vaultEditorCm) return vaultEditorCm.getValue();
  return document.querySelector('#vault-edit-text textarea')?.value ?? '';
}

/** The line under the editor: whether the JSON / XML in it is well-formed, and where it is not. */
function vaultEditorCheck() {
  return vaultShowCheck(document.getElementById('vault-edit-status'), vaultEditorKind, vaultEditorText());
}

/** Writes into [status] whether [text] is well-formed [kind]; returns the problem (null when well-formed or no kind). */
function vaultShowCheck(status, kind, text) {
  if (!status || !kind) return null;
  const name = kind.toUpperCase();
  const problem = vaultTextProblem(kind, text);
  status.className = 'vault-edit-status ' + (problem ? 'bad' : 'ok');
  status.textContent = !problem ? t('vaultEditKindOk', name)
    : problem.line ? t('vaultEditKindBad', name, problem.line, problem.column)
    : t('vaultEditKindBadNoPlace', name);
  return problem;
}

/** Re-indents the JSON in [cm], keeping its BOM, line ends and last line end. */
function vaultFormatCm(cm) {
  const text = cm.getValue();
  const bom = text.startsWith('\uFEFF') ? '\uFEFF' : '';
  const eol = cm.lineSeparator();
  const tail = /\r?\n$/.test(text) ? eol : '';
  cm.setValue(bom + vaultFormatJson(text.slice(bom.length), eol) + tail);
}

/** Before a save: text that is not well-formed JSON / XML is saved only after the admin says so. */
function vaultEditorSaveOk() {
  if (!vaultEditorKind || !vaultEditorCheck()) return true;
  return confirm(t('vaultEditInvalidConfirm', vaultEditorKind.toUpperCase()));
}

function formatVaultEdit() {
  if (!vaultEditorCm || vaultEditorKind !== 'json') return;
  if (vaultEditorCheck()) { toast(t('vaultEditFormatBad'), 'error'); return; }
  vaultFormatCm(vaultEditorCm);
  vaultEditorCheck();
}

// ── The upload card's "Text" tab: the same editor for a new file ──
// Mounted when the tab is first shown (CodeMirror cannot measure a hidden box).
// The kind follows the name typed next to it and how the text starts.

function vaultUploadCmNow() {
  return document.querySelector('#vault-upload-text .CodeMirror')?.CodeMirror || null;
}

function vaultUploadText() {
  const cm = vaultUploadCmNow();
  if (cm) return cm.getValue();
  return document.querySelector('#vault-upload-text textarea')?.value ?? '';
}

function mountVaultUploadEditor() {
  const host = document.getElementById('vault-upload-text');
  if (!host) return;
  if (!host.dataset.mounted) {
    host.dataset.mounted = '1';
    const cm = vaultMountEditor(host, '', '', false);
    let timer = null;
    const later = () => { clearTimeout(timer); timer = setTimeout(vaultUploadCheck, 250); };
    if (cm) cm.on('change', later); else host.querySelector('textarea')?.addEventListener('input', later);
    document.getElementById('vault-upload-key')?.addEventListener('input', later);
  }
  const cm = vaultUploadCmNow();
  if (cm) { cm.refresh(); cm.focus(); } else host.querySelector('textarea')?.focus();
  vaultUploadCheck();
}

function clearVaultUploadText() {
  const cm = vaultUploadCmNow();
  if (cm) cm.setValue('');
  const area = document.querySelector('#vault-upload-text textarea');
  if (area) area.value = '';
  vaultUploadCheck();
}

/** Colours the text by its kind and says under it whether it is well-formed. */
function vaultUploadCheck() {
  const status = document.getElementById('vault-upload-status');
  if (!status) return null;
  const text = vaultUploadText();
  const kind = vaultTextKind((document.getElementById('vault-upload-key')?.value || '').trim(), text);
  const cm = vaultUploadCmNow();
  const host = document.getElementById('vault-upload-text');
  if (cm && host && host.dataset.kind !== kind) { host.dataset.kind = kind; cm.setOption('mode', vaultCmMode(kind)); }
  const fmt = document.getElementById('vault-upload-format');
  if (fmt) fmt.style.display = cm && kind === 'json' && text.trim() ? '' : 'none';
  if (!kind || !text.trim()) { status.className = 'vault-edit-status'; status.textContent = ''; return null; }
  return vaultShowCheck(status, kind, text);
}

function formatVaultUpload() {
  const cm = vaultUploadCmNow();
  if (!cm) return;
  if (vaultUploadCheck()) { toast(t('vaultEditFormatBad'), 'error'); return; }
  vaultFormatCm(cm);
  vaultUploadCheck();
}

/** Loads the file's text into the editor card. The version it was read at goes with every save. */
async function openVaultEditor(apiId, key) {
  const box = document.getElementById('vault-editor');
  if (!box) return;
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}/content`, { quiet: true });
    if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error', 6000); return; }
    const data = await res.json();
    const aliasRes = await apiFetch(vaultAliasBase(apiId), { quiet: true }).catch(() => null);
    const aliases = aliasRes && aliasRes.ok ? (await aliasRes.json().catch(() => [])).filter(a => a.target === key) : [];
    const moveAliases = aliases.length === 0 ? '' : `
        <div style="color:#94a3b8;font-size:12px;margin-top:8px">${t('vaultEditMoveAliases')}
          ${aliases.map(a => `<label style="margin-left:10px;color:#c4b5fd"><input type="checkbox" class="vault-edit-move-alias" value="${esc(a.alias)}"/> ${esc(a.alias)}</label>`).join('')}
        </div>`;
    const kind = vaultTextKind(key, data.text);
    box.innerHTML = `
      <div style="color:#94a3b8;font-size:12px;margin-bottom:6px" id="vault-edit-version" data-version="${esc(data.version)}">${esc(t('vaultEditEditing', key, data.version))}</div>
      <div id="vault-edit-text" class="vault-cm"></div>
      <div id="vault-edit-status" class="vault-edit-status"></div>
      <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-top:10px">
        ${kind === 'json' ? `<button class="btn btn-secondary" id="vault-edit-format" data-action="formatVaultEdit">${t('vaultEditFormat')}</button>` : ''}
        <button class="btn btn-primary" id="vault-edit-save" data-action="saveVaultEdit" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('vaultEditSave', data.version + 1)}</button>
        <span style="color:#475569">|</span>
        <div class="form-group" style="margin:0">
          <label class="form-label">${t('vaultEditSaveAsName')}</label>
          <input type="text" id="vault-edit-saveas-key" placeholder="${esc(key)}-2" class="form-input" style="width:200px"/>
        </div>
        <button class="btn btn-secondary" id="vault-edit-saveas" data-action="saveVaultEditAs" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}" data-arg2="${esc(data.access_policy)}" data-arg3="${esc(data.encryption)}">${t('vaultEditSaveAs')}</button>
        <button class="btn btn-secondary" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('cancel')}</button>
      </div>${moveAliases}
      <div style="color:#64748b;font-size:11px;margin-top:8px;line-height:1.4">${t('vaultEditHint')}</div>`;
    // Handed over as a value, never as markup: the text is the file's.
    vaultEditorKind = kind;
    vaultEditorCm = vaultMountEditor(document.getElementById('vault-edit-text'), data.text, kind, false);
    if (vaultEditorCm) {
      let timer = null;
      vaultEditorCm.on('change', () => { clearTimeout(timer); timer = setTimeout(vaultEditorCheck, 250); });
    }
    vaultEditorCheck();
  } catch (err) { toast(err.message, 'error'); }
}

/** Save: the same file, the next version. Refused when someone saved since the editor opened. */
async function saveVaultEdit(apiId, key) {
  const text = vaultEditorText();
  if (!vaultEditorSaveOk()) return;
  const version = document.getElementById('vault-edit-version')?.dataset.version;
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}?ifVersion=${encodeURIComponent(version)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: new TextEncoder().encode(text)
    });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (res.status === 409) {
      // Said in the dashboard's language from the numbers, not with the server's sentence.
      const now = (await res.json().catch(() => null))?.currentVersion;
      toast(now === '0' ? t('vaultEditConflictGone') : t('vaultEditConflict', now || '?', version), 'error', 8000);
      return;
    }
    if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error', 6000); return; }
    const data = await res.json();
    toast(t('vaultEditSaved', key, data.version), 'success');
    showVaultFileDetail(apiId, key);
  } catch (err) { toast(err.message, 'error'); }
}

/**
 * Save as: the text becomes a new file under another name, with this file's
 * policy and encryption; this file stays as it is. Aliases ticked in the
 * editor are pointed at the new file.
 */
async function saveVaultEditAs(apiId, key, policy, encryption) {
  const text = vaultEditorText();
  const newKey = (document.getElementById('vault-edit-saveas-key')?.value || '').trim();
  if (!newKey) { toast(t('vaultEditSaveAsNeedName'), 'error'); return; }
  if (newKey === key) { toast(t('vaultEditSaveAsSameName'), 'error'); return; }
  if (!vaultEditorSaveOk()) return;
  const move = Array.from(document.querySelectorAll('.vault-edit-move-alias:checked')).map(el => el.value);
  try {
    // ifVersion=0: only a name nothing has yet.
    const qs = `?ifVersion=0&policy=${encodeURIComponent(policy)}&encryption=${encodeURIComponent(encryption)}&editable=true`;
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(newKey)}${qs}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: new TextEncoder().encode(text)
    });
    if (res.status === 202) return; // waits for a second admin; the aliases are moved by hand after it
    if (res.status === 409) { toast(t('vaultEditSaveAsExists', newKey), 'error', 6000); return; }
    if (!res.ok) { toast(await vaultErrorText(res, t('error')), 'error', 6000); return; }
    const data = await res.json();
    toast(t('vaultEditSavedAs', newKey, data.version), 'success');
    for (const alias of move) await putVaultAlias(apiId, alias, newKey);
    showVaultFileDetail(apiId, newKey);
  } catch (err) { toast(err.message, 'error'); }
}

async function uploadVaultFile(e, apiId) {
  e.preventDefault();
  const key = document.getElementById('vault-upload-key').value.trim();
  const file = document.getElementById('vault-upload-file').files[0];
  const text = file ? '' : vaultUploadText();
  const policy = document.getElementById('vault-upload-policy')?.value || 'token';
  const encryption = document.getElementById('vault-upload-encryption')?.value || 'plain';
  const expires = document.getElementById('vault-upload-expires')?.value || '';
  if (!key) return;

  // Content comes from EITHER an uploaded file OR the typed text (file wins).
  // Text is sent as UTF-8 octet-stream so the server stores identical bytes.
  let body;
  if (file) {
    body = await file.arrayBuffer();
  } else if (text.trim() !== '') {
    // Asked only when the name says JSON / XML: plain text that happens to start
    // with "[", "{" or "<" (an .ini section, an HTML fragment) uploads without a question.
    const named = vaultTextKind(key, '');
    if (named && vaultTextProblem(named, text) && !confirm(t('vaultUploadInvalidConfirm', named.toUpperCase()))) return;
    body = new TextEncoder().encode(text);
  } else {
    toast(t('vaultUploadNeedContent'), 'error');
    return;
  }

  try {
    // An empty date is not sent: a replaced file keeps the expiry it has.
    const qs = `?policy=${encodeURIComponent(policy)}&encryption=${encodeURIComponent(encryption)}` +
      (expires ? `&expiresAt=${encodeURIComponent(expires)}` : '');
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}${qs}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body
    });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (!res.ok) {
      const err = await res.json().catch(() => null);
      toast(err && err.error ? err.error : t('error'), 'error');
      return;
    }
    const data = await res.json();
    toast(t('vaultUploadSuccess', key, data.version, data.access_policy, data.encryption), 'success');
    setConfigApiTab('vault', apiId);
  } catch (err) { toast(t('error'), 'error'); }
}

/**
 * V2: Generate a per-device token for the given file. Plaintext is
 * returned ONCE; the server stores only SHA-256.
 */
async function generateVaultToken(apiId, key) {
  const asked = await pvInputDialog({
    title: t('tokenNewTitle', key),
    message: t('tokenNewMessage'),
    placeholder: t('tokenDevicePlaceholder'),
    okLabel: t('tokenNewCreate'),
    extra: vaultTokenHelp()
  });
  if (asked === null) return;
  const deviceId = asked.trim();
  if (!deviceId) { toast(t('tokenDeviceIdRequired'), 'error'); return; }
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}/tokens`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId })
    });
    // 202: waits for a second admin; the same click runs it once it is approved.
    if (res.status === 202) return;
    if (!res.ok) { toast(t('tokenGenError'), 'error'); return; }
    deliverVaultToken(await res.json());
    showVaultFileDetail(apiId, key);
  } catch (err) { toast(err.message, 'error'); }
}

// Devices that fetched the open file, for the token window's "pick one" row (set by showVaultFileDetail).
let vaultKnownDevices = [];

/**
 * What the "new token" window shows under its box: the devices that already
 * fetched this file (a click fills the box) and where an app reads its id.
 * Built as nodes, so a device's name is never markup.
 */
function vaultTokenHelp() {
  const wrap = document.createElement('div');
  wrap.id = 'vault-token-help';
  wrap.style.cssText = 'font-size:12px;color:#94a3b8;line-height:1.5;margin-bottom:16px';
  const heading = (text) => {
    const el = document.createElement('div');
    el.textContent = text;
    el.style.cssText = 'color:#e2e8f0;font-weight:600;margin:10px 0 4px';
    wrap.appendChild(el);
  };
  const line = (text) => { const el = document.createElement('div'); el.textContent = text; wrap.appendChild(el); };
  const code = (text) => {
    const el = document.createElement('code');
    el.textContent = text;
    el.style.cssText = 'display:block;font-family:ui-monospace,Menlo,monospace;font-size:11.5px;color:#e2e8f0;background:#0f172a;border:1px solid #334155;border-radius:6px;padding:6px 8px;margin:4px 0;word-break:break-all';
    wrap.appendChild(el);
  };
  if (vaultKnownDevices.length > 0) {
    heading(t('tokenHelpKnown'));
    const row = document.createElement('div');
    row.style.cssText = 'display:flex;flex-wrap:wrap;gap:6px';
    vaultKnownDevices.slice(0, 12).forEach(d => {
      const pick = document.createElement('button');
      pick.type = 'button';
      pick.className = 'btn btn-secondary btn-sm vault-token-pick';
      pick.textContent = d.label && d.label !== d.id ? `${d.label} · ${d.id}` : d.id;
      pick.addEventListener('click', () => {
        const input = document.getElementById('pv-input-dialog-input');
        if (input) { input.value = d.id; input.focus(); }
      });
      row.appendChild(pick);
    });
    wrap.appendChild(row);
  }
  heading(t('tokenHelpAndroid'));
  line(t('tokenHelpAndroidText'));
  code('Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID)');
  heading(t('tokenHelpIos'));
  line(t('tokenHelpIosText'));
  code('UIDevice.current.identifierForVendor?.uuidString.lowercased()');
  line(t('tokenHelpNote'));
  return wrap;
}

// A vault token is shown once (the server keeps its SHA-256 only). Also the Run
// button of an approved request (app-governance.js).
function deliverVaultToken(data) {
  return pvShowSecret(t('vaultTokenTitle'), t('vaultTokenMessage'), data.token);
}

/**
 * Dosya içeriğine dokunmadan erişim politikasını ve şifreleme modunu
 * değiştirir. Kaydedince hem detay hem de vault listesi tazelenir, böylece
 * listedeki rozet anında güncellenir.
 */
async function saveVaultFilePolicy(apiId, key) {
  const policy = document.getElementById(`policy-edit-${key}`)?.value;
  const encryption = document.getElementById(`encryption-edit-${key}`)?.value;
  if (!policy || !encryption) return;
  const expiresInput = document.getElementById(`expires-edit-${key}`);
  // The date field is always sent: an emptied field clears the expiry.
  const body = { access_policy: policy, encryption };
  if (expiresInput) body.expires_at = expiresInput.value || '';
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}/policy`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (!res.ok) {
      const err = await res.json().catch(() => null);
      toast(err && err.error ? err.error : t('policySaveError'), 'error');
      return;
    }
    toast(t('policySaved', `${policy} / ${encryption}`), 'success');
    showVaultFileDetail(apiId, key);
  } catch (err) { toast(err.message, 'error'); }
}

/** A file's expiry as a coloured badge: none, valid, expiring (≤ 30 days) or expired. */
function vaultExpiryBadge(expiresAt) {
  if (!expiresAt) return '<span style="color:#475569">—</span>';
  const ms = Date.parse(expiresAt);
  if (Number.isNaN(ms)) return `<span class="mono" style="font-size:11px">${esc(expiresAt)}</span>`;
  const days = Math.floor((ms - Date.now()) / 86400000);
  const level = days < 0 ? 'expired' : days <= 30 ? 'warning' : 'ok';
  const color = level === 'expired' ? '#ef4444' : level === 'warning' ? '#f59e0b' : '#22c55e';
  const locale = lang === 'tr' ? 'tr-TR' : 'en-US';
  const text = days < 0 ? t('certExpiredAgo', Math.abs(days)) : t('certDaysLeft', days);
  return `<span data-expiry-level="${level}" style="color:${color};font-weight:600;font-size:11px" title="${esc(new Date(ms).toLocaleString(locale))}">${level === 'expired' ? '✗' : level === 'warning' ? '⚠' : '✓'} ${esc(text)}</span>`;
}

async function revokeVaultToken(apiId, tokenId, keyForRefresh) {
  if (!confirm(t('tokenRevokeConfirm'))) return;
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/tokens/${tokenId}`, { method: 'DELETE' });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (!res.ok) { toast(t('tokenRevokeError'), 'error'); return; }
    toast(t('tokenRevoked'), 'success');
    showVaultFileDetail(apiId, keyForRefresh);
  } catch (err) { toast(err.message, 'error'); }
}

async function deleteVaultFile(apiId, key) {
  if (!confirm(t('deleteFileConfirm', key))) return;
  try {
    const res = await apiFetch(`${vaultBase(apiId)}/${encodeURIComponent(key)}`, { method: 'DELETE' });
    if (res.status === 202) return; // waits for a second admin; apiFetch said so
    if (!res.ok) { toast(t('error'), 'error'); return; }
    toast(t('fileDeleted', key), 'success');
    setConfigApiTab('vault', apiId);
  } catch (err) { toast(t('error'), 'error'); }
}

async function showVaultFileDetail(apiId, key) {
  const content = document.getElementById('content');
  const locale = lang === 'tr' ? 'tr-TR' : 'en-US';
  content.innerHTML = `<div class="loading">${t('loading')}</div>`;

  try {
    // Parallel fetch: distribution history + token list + dosya listesi.
    // Dosya listesi, bu anahtarın güncel access_policy / encryption değerini
    // öğrenmek için gerekiyor (ayrı bir "tek dosya" ucu yok).
    const base = vaultBase(apiId);
    const [distRes, tokensRes, filesRes, aliasRes, storedRes] = await Promise.all([
      apiFetch(`${base}/distributions/${encodeURIComponent(key)}`),
      apiFetch(`${base}/${encodeURIComponent(key)}/tokens`),
      apiFetch(base),
      apiFetch(vaultAliasBase(apiId), { quiet: true }).catch(() => null),
      apiFetch(`${base}/${encodeURIComponent(key)}/versions`, { quiet: true }).catch(() => null)
    ]);
    const storedList = storedRes && storedRes.ok ? await storedRes.json().catch(() => []) : [];
    const storedVersions = Array.isArray(storedList) ? storedList : [];
    const dists = await distRes.json();
    const tokens = tokensRes.ok ? await tokensRes.json() : [];
    const allFiles = filesRes.ok ? await filesRes.json() : [];
    const fileList = Array.isArray(allFiles) ? allFiles : [];
    const entry = fileList.find(f => f.key === key) || {};
    const aliasList = aliasRes && aliasRes.ok ? await aliasRes.json().catch(() => []) : [];
    const allAliases = Array.isArray(aliasList) ? aliasList : [];
    // [key] is an alias when no file has the name: the page then shows where it
    // points, its tokens and its downloads; policy and content are the file's.
    const aliasEntry = entry.key ? null : allAliases.find(a => a.alias === key) || null;
    const aliasesOfFile = allAliases.filter(a => a.target === key).map(a => a.alias);
    const curLabel = entry.label || '';
    const curDescription = entry.description || '';
    const curEditable = entry.panel_editable === 'true';
    const curPolicy = entry.access_policy || 'token';
    const curEncryption = entry.encryption || 'plain';
    const curExpires = entry.expires_at ? String(entry.expires_at).slice(0, 10) : '';

    // Version timeline: group by version → first seen, last seen, ok/failed counts
    const byVer = {};
    for (const d of dists) {
      const v = d.version;
      if (!byVer[v]) byVer[v] = { version: v, first: d.timestamp, last: d.timestamp, ok: 0, failed: 0, devices: new Set() };
      const b = byVer[v];
      if (d.timestamp < b.first) b.first = d.timestamp;
      if (d.timestamp > b.last) b.last = d.timestamp;
      if (d.status === 'downloaded' || d.status === 'cached') b.ok++; else b.failed++;
      b.devices.add(d.deviceId);
    }
    const versions = Object.values(byVer).sort((a, b) => b.version - a.version);

    // Device summary: per deviceId → count, last version, last timestamp, ok/failed
    const byDev = {};
    for (const d of dists) {
      const id = d.deviceId;
      if (!byDev[id]) byDev[id] = { deviceId: id, deviceLabel: d.deviceManufacturer ? `${d.deviceManufacturer} ${d.deviceModel || ''}`.trim() : id, enrollmentLabel: d.enrollmentLabel, count: 0, ok: 0, failed: 0, lastVersion: d.version, lastTimestamp: d.timestamp };
      const b = byDev[id];
      b.count++;
      if (d.status === 'downloaded' || d.status === 'cached') b.ok++; else b.failed++;
      if (d.timestamp > b.lastTimestamp) { b.lastTimestamp = d.timestamp; b.lastVersion = d.version; }
    }
    const devices = Object.values(byDev).sort((a, b) => b.count - a.count);

    // Paged like the other history tables; each list keeps its own page.
    const fileKey = apiId + ':' + key;
    const reloadKey = '_reloadVaultFile_' + fileKey.replace(/[^a-zA-Z0-9]/g, '_');
    window[reloadKey] = () => showVaultFileDetail(apiId, key);
    const verPag = pagSlice(versions, 'vault-file-versions:' + fileKey);
    const devPag = pagSlice(devices, 'vault-file-devices:' + fileKey);
    vaultKnownDevices = devices.map(d => ({ id: d.deviceId, label: d.deviceLabel }));
    const fullPag = pagSlice(dists, 'vault-file-history:' + fileKey);
    const tokenPag = pagSlice(tokens, 'vault-file-tokens:' + fileKey);
    const nav = (pag, k) => pag.total ? pagControls(k, pag, reloadKey) : '';

    const verRows = versions.length === 0
      ? `<tr><td colspan="5" class="empty-msg">${t('vaultNoDistHistory')}</td></tr>`
      : verPag.slice.map((v, i) => `<tr class="${verPag.page === 0 && i === 0 ? 'row-latest' : ''}">
          <td style="font-weight:700;color:#a78bfa">v${v.version}</td>
          <td>${v.devices.size}</td>
          <td style="color:#22c55e;font-weight:600">✓ ${v.ok}</td>
          <td style="color:${v.failed > 0 ? '#ef4444' : '#64748b'};font-weight:600">✗ ${v.failed}</td>
          <td style="color:#64748b;font-size:11px">${new Date(v.last).toLocaleString(locale)}</td>
        </tr>`).join('');

    const devRows = devices.length === 0
      ? `<tr><td colspan="5" class="empty-msg">${t('vaultNoDistHistory')}</td></tr>`
      : devPag.slice.map((d, i) => `<tr class="${devPag.page === 0 && i === 0 ? 'row-latest' : ''}" style="cursor:pointer" data-action="showDeviceDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(d.deviceId)}">
          <td><span class="source-badge android-src">📱 ${esc(d.deviceLabel)}</span></td>
          <td>${d.count}</td>
          <td style="color:#22c55e">✓ ${d.ok}</td>
          <td style="color:${d.failed > 0 ? '#ef4444' : '#64748b'}">✗ ${d.failed}</td>
          <td>v${d.lastVersion} <span style="color:#64748b;font-size:11px">· ${new Date(d.lastTimestamp).toLocaleString(locale)}</span></td>
        </tr>`).join('');

    const fullRows = dists.length === 0
      ? `<tr><td colspan="5" class="empty-msg">${t('vaultNoDistHistory')}</td></tr>`
      : fullPag.slice.map((d, i) => {
          const ok = d.status === 'downloaded' || d.status === 'cached';
          const device = d.deviceManufacturer ? `📱 ${esc(d.deviceManufacturer)} ${esc(d.deviceModel || '')}` : esc(d.deviceId);
          return `<tr class="${fullPag.page === 0 && i === 0 ? 'row-latest' : ''}">
            <td><span class="source-badge android-src" style="cursor:pointer" data-action="showDeviceDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(d.deviceId)}">${device}</span></td>
            <td>v${d.version}</td>
            <td style="color:${vaultStatusStyle(d.status).color};font-weight:600">${vaultStatusStyle(d.status).icon} ${esc(d.status)}</td>
            <td style="color:#64748b;font-size:11px">${esc(d.enrollmentLabel) || '—'}</td>
            <td style="color:#64748b;font-size:11px">${new Date(d.timestamp).toLocaleString(locale)}</td>
          </tr>`;
        }).join('');

    // V2: token management rows. tokens[] returns SHA-256'd rows — plaintext
    // is only returned by POST /tokens (below) at generation time.
    const tokenRows = tokens.length === 0
      ? `<tr><td colspan="4" class="empty-msg">${t('tokenNoRows')}</td></tr>`
      : tokenPag.slice.map((tk, i) => {
          const revokedColor = tk.revoked ? '#64748b' : '#22c55e';
          const revokedLabel = tk.revoked ? t('tokenStatusRevoked') : t('tokenStatusActive');
          const btn = tk.revoked
            ? `<span style="color:#64748b;font-size:11px">${t('tokenBtnDash')}</span>`
            : `<span style="cursor:pointer;color:#ef4444;font-size:11px" data-action="revokeVaultToken" data-arg0="${esc(apiId)}" data-arg1="${tk.id}" data-arg2="${esc(key)}">${t('tokenBtnRevoke')}</span>`;
          return `<tr class="${tokenPag.page === 0 && i === 0 ? 'row-latest' : ''}">
            <td style="font-family:monospace;color:#7dd3fc">${esc(tk.deviceId)}</td>
            <td style="color:${revokedColor};font-weight:600">${revokedLabel}</td>
            <td style="color:#64748b;font-size:11px">${new Date(tk.createdAt).toLocaleString(locale)}</td>
            <td>${btn}</td>
          </tr>`;
        }).join('');

    content.innerHTML = `
      <div class="section-header">
        <div>
          <div class="section-title-main" style="color:${aliasEntry ? '#c4b5fd' : '#7dd3fc'}">${esc(key)}${aliasEntry ? ` <span style="font-size:12px;color:#94a3b8;font-weight:400">${t('vaultAliasBadge')} → ${esc(aliasEntry.target)}</span>` : ''}${curLabel ? ` <span style="font-size:13px;color:#94a3b8;font-weight:400">— ${esc(curLabel)}</span>` : ''}</div>
          <div class="section-sub">${curDescription ? esc(curDescription) + ' · ' : ''}${t('vaultDistTitle')} — ${dists.length} · ${versions.length} versiyon · ${devices.length} cihaz${aliasesOfFile.length ? ` · ${t('vaultAliasesOfFile')}: ${aliasesOfFile.map(esc).join(', ')}` : ''}</div>
        </div>
        <div style="display:flex;gap:8px">
          <button class="btn btn-secondary" data-action="setConfigApiTab" data-arg0="vault" data-arg1="${esc(apiId)}">← ${t('back')}</button>
          <span style="cursor:pointer;color:#60a5fa;font-size:16px" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">&#x21bb;</span>
        </div>
      </div>

      ${aliasEntry ? `
      <div class="card" id="vault-alias-detail">
        <div class="card-title">${t('vaultAliasRetargetTitle')}</div>
        <div style="color:#94a3b8;font-size:12px;margin-bottom:10px;line-height:1.4">${t('vaultAliasRetargetHint', aliasEntry.version)}</div>
        <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap">
          <div class="form-group" style="margin:0">
            <label class="form-label">${t('vaultAliasTarget')}</label>
            <select id="vault-alias-retarget" class="form-input" style="min-width:240px">${vaultFileOptions(fileList, aliasEntry.target)}</select>
          </div>
          <button class="btn btn-primary" id="vault-alias-retarget-save" data-action="retargetVaultAlias" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('vaultAliasRetargetBtn')}</button>
          ${aliasEntry.target_exists
            ? `<button class="btn btn-secondary" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(aliasEntry.target)}">${esc(t('vaultAliasOpenFile', aliasEntry.target))}</button>`
            : `<span style="color:#ef4444;font-size:12px">✗ ${t('vaultAliasTargetGoneHint')}</span>`}
          <button class="btn btn-secondary" style="color:#ef4444" data-action="deleteVaultAlias" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('vaultAliasDeleteBtn')}</button>
        </div>
      </div>` : `
      <div class="card" id="vault-info-card">
        <div class="card-title">${t('vaultInfoTitle')}</div>
        <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap">
          <div class="form-group" style="margin:0">
            <label class="form-label">${t('vaultInfoLabel')}</label>
            <input type="text" id="vault-info-label" maxlength="80" class="form-input" style="width:220px" value="${esc(curLabel)}" placeholder="${esc(t('vaultInfoLabelPlaceholder'))}"/>
          </div>
          <div class="form-group" style="margin:0;flex:1;min-width:240px">
            <label class="form-label">${t('vaultInfoDescription')}</label>
            <input type="text" id="vault-info-description" maxlength="500" class="form-input" style="width:100%" value="${esc(curDescription)}"/>
          </div>
          <label style="color:#e2e8f0;font-size:12px;display:flex;align-items:center;gap:6px;padding-bottom:8px">
            <input type="checkbox" id="vault-info-editable" ${curEditable ? 'checked' : ''}/> ${t('vaultInfoEditable')}
          </label>
          <button class="btn btn-primary" id="vault-info-save" data-action="saveVaultFileInfo" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}" data-arg2="${esc(curPolicy)}" data-arg3="${esc(curEncryption)}">${t('save')}</button>
        </div>
        <div style="color:#94a3b8;font-size:11px;margin-top:8px;line-height:1.4">${t('vaultInfoEditableHint')}</div>
      </div>

      <div class="card" id="vault-editor-card">
        <div class="card-title">${t('vaultEditTitle')}</div>
        <div id="vault-editor">${curEditable
          ? `<button class="btn btn-primary" id="vault-edit-open" data-action="openVaultEditor" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('vaultEditOpen')}</button>
             <span style="color:#64748b;font-size:11px;margin-left:8px">${t('vaultEditOpenHint')}</span>`
          : `<span style="color:#64748b;font-size:12px">${t('vaultEditClosed')}</span>`}</div>
      </div>`}

      ${aliasEntry ? '' : renderVaultStoredVersions(apiId, key, storedVersions, curEditable, locale)}

      <!-- Erişim politikası / şifreleme düzenleme. Sunucuda
           PUT {base}/{key}/policy ucu vardı ama arayüzden erişilemiyordu:
           bir dosyanın politikası ancak yeniden yükleyerek değiştirilebiliyordu. -->
      <div class="card" ${aliasEntry ? 'style="display:none"' : ''}>
        <div class="card-title">${t('policyEditTitle')}</div>
        <div style="color:#94a3b8;font-size:12px;margin-bottom:10px">${t('policyEditHint')}</div>
        <div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap">
          <div class="form-group" style="margin:0">
            <label class="form-label">${t('policyLabel')}</label>
            <select id="policy-edit-${esc(key)}" class="form-input" style="width:160px">
              <option value="token" ${curPolicy === 'token' ? 'selected' : ''}>${t('policyTokenOpt')}</option>
              <option value="token_mtls" ${curPolicy === 'token_mtls' ? 'selected' : ''}>${t('policyTokenMtlsOpt')}</option>
              <option value="public" ${curPolicy === 'public' ? 'selected' : ''}>${t('policyPublicOpt')}</option>
              <option value="api_key" ${curPolicy === 'api_key' ? 'selected' : ''}>${t('policyApiKeyOpt')}</option>
            </select>
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">${t('encryptionLabel')}</label>
            <select id="encryption-edit-${esc(key)}" class="form-input" style="min-width:140px">
              <option value="plain" ${curEncryption === 'plain' ? 'selected' : ''}>plain</option>
              <option value="at_rest" ${curEncryption === 'at_rest' ? 'selected' : ''}>at_rest</option>
              <option value="end_to_end" ${curEncryption === 'end_to_end' ? 'selected' : ''}>end_to_end</option>
              <option value="user_auth" ${curEncryption === 'user_auth' ? 'selected' : ''}>${t('encUserAuthOpt')}</option>
            </select>
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">${t('vaultExpiry')}</label>
            <input type="date" id="expires-edit-${esc(key)}" class="form-input" style="width:150px" value="${esc(curExpires)}" title="${esc(t('vaultExpiryHint'))}"/>
          </div>
          <button class="btn btn-primary" data-action="saveVaultFilePolicy" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('policySaveBtn')}</button>
          <span style="color:#64748b;font-size:11px">${t('policyCurrent')}: <b style="color:#7dd3fc">${esc(curPolicy)}</b> / <b style="color:#7dd3fc">${esc(curEncryption)}</b> · ${t('vaultExpiry')}: ${vaultExpiryBadge(entry.expires_at)}</span>
        </div>
      </div>

      <div class="card">
        <div class="card-title">${t('vaultVersionTimeline')} (${versions.length})</div>
        <table class="data-table">
          <thead><tr><th>${t('vaultVersion')}</th><th>${t('vaultDevice')}</th><th>${t('vaultSuccess')}</th><th>${t('vaultFailed')}</th><th>${t('vaultLastFetch')}</th></tr></thead>
          <tbody>${verRows}</tbody>
        </table>${nav(verPag, 'vault-file-versions:' + fileKey)}
      </div>

      <div class="card">
        <div class="card-title">${t('vaultDeviceSummary')} (${devices.length})</div>
        <table class="data-table">
          <thead><tr><th>${t('vaultDevice')}</th><th>${t('vaultFetchCount')}</th><th>${t('vaultSuccess')}</th><th>${t('vaultFailed')}</th><th>${t('vaultLastVersion')}</th></tr></thead>
          <tbody>${devRows}</tbody>
        </table>${nav(devPag, 'vault-file-devices:' + fileKey)}
      </div>

      <!-- V2: token management -->
      <div class="card">
        <div class="card-title" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <span>${t('tokenMgmtTitle')} (${tokens.length})</span>
          <div style="display:flex;gap:6px;align-items:center">
            <button class="btn btn-primary" style="padding:4px 10px;font-size:12px" data-action="generateVaultToken" data-arg0="${esc(apiId)}" data-arg1="${esc(key)}">${t('tokenNewBtn')}</button>
          </div>
        </div>
        <div style="color:#94a3b8;font-size:11px;margin-bottom:8px">${t('tokenMgmtHint')}</div>
        <table class="data-table">
          <thead><tr><th>${t('tokenColDeviceId')}</th><th>${t('tokenColStatus')}</th><th>${t('tokenColCreated')}</th><th></th></tr></thead>
          <tbody>${tokenRows}</tbody>
        </table>${nav(tokenPag, 'vault-file-tokens:' + fileKey)}
      </div>

      <div class="card">
        <div class="card-title">${t('vaultFullHistory')} (${dists.length})</div>
        <table class="data-table">
          <thead><tr><th>${t('vaultDevice')}</th><th>${t('vaultVersion')}</th><th>${t('vaultStatus')}</th><th>${t('vaultLabel')}</th><th>${t('vaultTimestamp')}</th></tr></thead>
          <tbody>${fullRows}</tbody>
        </table>${nav(fullPag, 'vault-file-history:' + fileKey)}
      </div>`;
  } catch (e) {
    content.innerHTML = `<div class="card"><div class="empty-msg">${t('error')}: ${esc(e.message)}</div></div>`;
  }
}

async function showDeviceDetail(apiId, deviceId) {
  const content = document.getElementById('content');
  const locale = lang === 'tr' ? 'tr-TR' : 'en-US';
  content.innerHTML = `<div class="loading">${t('loading')}</div>`;

  try {
    // The device's keys are a second, independent read: a failure leaves the card out, not the page.
    const [res, keysRes] = await Promise.all([
      apiFetch(`${vaultBase(apiId)}/distributions/device/${encodeURIComponent(deviceId)}`),
      apiFetch(`${vaultBase(apiId)}/devices/${encodeURIComponent(deviceId)}/keys`, { quiet: true }).catch(() => null)
    ]);
    const dists = await res.json();
    const keys = keysRes && keysRes.ok ? await keysRes.json().catch(() => null) : null;
    if (!Array.isArray(dists)) {
      content.innerHTML = `<div class="card"><div class="empty-msg">${t('error')}: ${esc(JSON.stringify(dists).slice(0, 120))}</div></div>`;
      return;
    }

    const deviceLabel = esc(dists.length > 0 && dists[0].deviceManufacturer
      ? `${dists[0].deviceManufacturer} ${dists[0].deviceModel || ''}`.trim()
      : deviceId);
    const enrollmentLabel = esc(dists.length > 0 ? (dists[0].enrollmentLabel || '—') : '—');

    // Per-file summary
    const byKey = {};
    for (const d of dists) {
      const k = d.vaultKey;
      if (!byKey[k]) byKey[k] = { vaultKey: k, count: 0, ok: 0, failed: 0, lastVersion: d.version, lastTimestamp: d.timestamp, versions: new Set() };
      const b = byKey[k];
      b.count++;
      b.versions.add(d.version);
      if (d.status === 'downloaded' || d.status === 'cached') b.ok++; else b.failed++;
      if (d.timestamp > b.lastTimestamp) { b.lastTimestamp = d.timestamp; b.lastVersion = d.version; }
    }
    const files = Object.values(byKey).sort((a, b) => b.count - a.count);

    const devFilesPagKey = 'dev-files-' + apiId + '-' + deviceId;
    const devFilesPagInfo = pagSlice(files, devFilesPagKey);
    const fileRows = files.length === 0
      ? `<tr><td colspan="5" class="empty-msg">${t('vaultNoDistHistory')}</td></tr>`
      : devFilesPagInfo.slice.map((f, i) => `<tr class="${devFilesPagInfo.page === 0 && i === 0 ? 'row-latest' : ''}" style="cursor:pointer" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(f.vaultKey)}">
          <td style="font-weight:600;color:#7dd3fc">${esc(f.vaultKey)}</td>
          <td>${f.count}</td>
          <td style="color:#22c55e">✓ ${f.ok}</td>
          <td style="color:${f.failed > 0 ? '#ef4444' : '#64748b'}">✗ ${f.failed}</td>
          <td>v${f.lastVersion} <span style="color:#64748b;font-size:11px">· ${new Date(f.lastTimestamp).toLocaleString(locale)}</span></td>
        </tr>`).join('');
    const devFullPagKey = 'dev-full-' + apiId + '-' + deviceId;
    const devFullPagInfo = pagSlice(dists, devFullPagKey);
    const fullRows = dists.length === 0
      ? `<tr><td colspan="4" class="empty-msg">${t('vaultNoDistHistory')}</td></tr>`
      : devFullPagInfo.slice.map((d, i) => {
          const ok = d.status === 'downloaded' || d.status === 'cached';
          return `<tr class="${devFullPagInfo.page === 0 && i === 0 ? 'row-latest' : ''}">
            <td style="font-weight:600;color:#7dd3fc;cursor:pointer" data-action="showVaultFileDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(d.vaultKey)}">${esc(d.vaultKey)}</td>
            <td>v${d.version}</td>
            <td style="color:${vaultStatusStyle(d.status).color};font-weight:600">${vaultStatusStyle(d.status).icon} ${esc(d.status)}</td>
            <td style="color:#64748b;font-size:11px">${new Date(d.timestamp).toLocaleString(locale)}</td>
          </tr>`;
        }).join('');
    const devReloadKey = '_reloadDeviceDetail_' + (apiId + '_' + deviceId).replace(/[^a-zA-Z0-9]/g,'_');
    window[devReloadKey] = () => showDeviceDetail(apiId, deviceId);
    const devFilesPagNav = devFilesPagInfo ? pagControls(devFilesPagKey, devFilesPagInfo, devReloadKey) : '';
    const devFullPagNav  = devFullPagInfo  ? pagControls(devFullPagKey,  devFullPagInfo,  devReloadKey) : '';

    content.innerHTML = `
      <div class="section-header">
        <div>
          <div class="section-title-main" style="color:#7dd3fc">📱 ${deviceLabel}</div>
          <div class="section-sub">${esc(deviceId)} · ${enrollmentLabel} · ${dists.length} ${t('vaultFetchCount').toLowerCase()} · ${files.length} ${t('vaultUniqueKeys').toLowerCase()}</div>
        </div>
        <div style="display:flex;gap:8px">
          <button class="btn btn-secondary" data-action="setConfigApiTab" data-arg0="vault" data-arg1="${esc(apiId)}">← ${t('back')}</button>
          <span style="cursor:pointer;color:#60a5fa;font-size:16px" data-action="showDeviceDetail" data-arg0="${esc(apiId)}" data-arg1="${esc(deviceId)}">&#x21bb;</span>
        </div>
      </div>

      <div class="card">
        <div class="card-title">${t('vaultFileSummary')} (${files.length})</div>
        <table class="data-table">
          <thead><tr><th>${t('vaultKey')}</th><th>${t('vaultFetchCount')}</th><th>${t('vaultSuccess')}</th><th>${t('vaultFailed')}</th><th>${t('vaultLastVersion')}</th></tr></thead>
          <tbody>${fileRows}</tbody>
        </table>${devFilesPagNav}
      </div>

      <div class="card">
        <div class="card-title">${t('vaultFullHistory')} (${dists.length})</div>
        <table class="data-table">
          <thead><tr><th>${t('vaultKey')}</th><th>${t('vaultVersion')}</th><th>${t('vaultStatus')}</th><th>${t('vaultTimestamp')}</th></tr></thead>
          <tbody>${fullRows}</tbody>
        </table>${devFullPagNav}
      </div>
      ${renderDeviceKeysCard(keys, locale)}`;
  } catch (e) {
    content.innerHTML = `<div class="card"><div class="empty-msg">${t('error')}: ${esc(e.message)}</div></div>`;
  }
}

/**
 * The device's E2E and user-auth keys (GET …/vault/devices/{deviceId}/keys):
 * which algorithm its end_to_end / user_auth files are wrapped with —
 * RSA-OAEP-SHA256 (MGF1-SHA1) for Android, RSA-OAEP-SHA256-MGF1-SHA256 for iOS.
 */
function renderDeviceKeysCard(keys, locale) {
  if (!keys || typeof keys !== 'object') return '';
  const row = (label, k) => {
    if (!k || typeof k !== 'object') {
      return `<tr><td>${esc(label)}</td><td colspan="3" class="muted">${esc(t('vaultKeyNone'))}</td></tr>`;
    }
    const platform = k.algorithm === 'RSA-OAEP-SHA256-MGF1-SHA256' ? 'iOS' : k.algorithm === 'RSA-OAEP-SHA256' ? 'Android' : '';
    const registered = k.registeredAt ? new Date(k.registeredAt).toLocaleString(locale) : '—';
    return `<tr>
        <td>${esc(label)}</td>
        <td class="mono small">${esc(k.algorithm || '—')}</td>
        <td class="small">${esc(platform || '—')}</td>
        <td style="color:#64748b;font-size:11px">${esc(registered)}</td>
      </tr>`;
  };
  return `<div class="card">
      <div class="card-title">${esc(t('vaultDeviceKeys'))}</div>
      <div class="card-hint">${esc(t('vaultDeviceKeysHint'))}</div>
      <table class="data-table">
        <thead><tr><th>${esc(t('vaultKeyPurpose'))}</th><th>${esc(t('vaultKeyAlgorithm'))}</th><th>${esc(t('vaultKeyPlatform'))}</th><th>${esc(t('vaultKeyRegistered'))}</th></tr></thead>
        <tbody>${row(t('vaultKeyE2e'), keys.e2e)}${row(t('vaultKeyUserAuth'), keys.userAuth)}</tbody>
      </table>
    </div>`;
}

// Distribution status badge: distinguish a fresh download from a 304 cache-hit.
function vaultStatusStyle(status) {
  if (status === 'cached')     return { icon: '💾', color: '#94a3b8' }; // served from local cache (304)
  if (status === 'downloaded') return { icon: '✓',  color: '#22c55e' }; // fresh download
  return { icon: '✗', color: '#ef4444' };                              // failed / unknown
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}
