// Settings export / import (Setup wizard, step 1, under the Settings card).
//
// "Export" downloads GET /api/v1/settings/export. "Import" reads a file the
// admin picks, asks POST /api/v1/settings/import/preview what it would change
// here, draws that difference, and only on "Apply" sends the same file to
// POST /api/v1/settings/import — which waits for a second admin when
// approvals are on (apiFetch shows that). Everything the file and the server
// say is drawn through esc(): a file is someone else's text.

Object.assign(i18n.tr, {
  xferTitle: 'Ayarları Taşı',
  xferHint: 'Bu sunucunun ayarlarını bir dosyaya indir; başka bir sunucuda ya da burada geri yükle. Dosyada sunucu ayarları, Config API\'ler, pin\'ler, güven kökleri, host listeleri, vault dosyalarının erişim kuralları ve atestasyon politikası var. Parolalar, anahtarlar, sertifikalar, vault dosyalarının içeriği ve kayıt kodları dosyaya girmez; onlar sunucuda kalır.',
  xferImportHint: 'Geri yüklerken yalnızca ekleme ve güncelleme yapılır, hiçbir şey silinmez. Değişen pin\'ler bu sunucuda yeni sürüm olarak yayımlanır. Bu sunucuda olmayan bir Config API durdurulmuş olarak oluşturulur; sen başlatana kadar hiçbir port dinlenmez. Önce ne değişeceği gösterilir, sonra sen onaylarsın.',
  xferExport: 'Dışa aktar', xferImport: 'İçe aktar…',
  xferExported: 'Dosya indirildi. Kimin ne zaman indirdiği denetim kaydına yazıldı.',
  xferExportFailed: 'Dışa aktarılamadı: {0}',
  xferReading: 'Dosya okunuyor…',
  xferRefused: 'Bu dosya içe aktarılamaz: {0}',
  xferFrom: 'Dosya: {0} indirmiş, {1}',
  xferPreviewTitle: 'Bu dosya bu sunucuda şunları değiştirecek ({0})',
  xferNothing: 'Dosya bu sunucuda hiçbir şeyi değiştirmiyor.',
  xferColSection: 'Bölüm', xferColApi: 'Config API', xferColItem: 'Ne', xferColBefore: 'Şimdi', xferColAfter: 'Sonra',
  xferSkippedTitle: 'Dosyadan alınmayacaklar', xferProblemsTitle: 'Bu dosya şu haliyle uygulanamaz',
  xferFloor: 'Dikkat: dosya, üretim profilinin reddettiği atestasyon bayraklarını gevşetiyor ({0}). Bu, ikinci bir yöneticinin onayı olmadan yapılamaz.',
  xferApply: 'Uygula', xferCancel: 'Vazgeç',
  xferConfirm: '{0} değişiklik bu sunucuya yazılsın mı? İki kişi onayı açıksa istek ikinci yöneticiyi bekler.',
  xferDone: 'Ayarlar içe aktarıldı.', xferDoneRestart: 'Ayarlar içe aktarıldı. Sunucu ayarları, sunucu yeniden başlayınca geçerli olacak.',
  xferNotApplied: 'Uygulanmadı: {0}',
  xferServer: 'sunucu',
  xferSection_server_settings: 'Sunucu ayarları', 'xferSection_Config APIs': 'Config API\'ler', xferSection_pins: 'Pin\'ler',
  'xferSection_trust roots': 'Güven kökleri', 'xferSection_host lists': 'Host listeleri', 'xferSection_vault files': 'Vault dosyaları',
  xferSection_attestation: 'Atestasyon'
});

Object.assign(i18n.en, {
  xferTitle: 'Move Settings',
  xferHint: 'Download this server\'s settings to a file; load them on another server or here again. The file holds the server settings, Config APIs, pins, trust roots, host lists, vault file access rules and the attestation policy. Passwords, keys, certificates, vault file contents and enrollment codes never go in it; they stay on the server.',
  xferImportHint: 'An import only adds and updates; it removes nothing. Pins that change are published here as new versions. A Config API this server lacks is created stopped: nothing listens until you start it. You first see what would change, then you confirm.',
  xferExport: 'Export', xferImport: 'Import…',
  xferExported: 'File downloaded. Who downloaded it, and when, is in the audit log.',
  xferExportFailed: 'Export failed: {0}',
  xferReading: 'Reading the file…',
  xferRefused: 'This file cannot be imported: {0}',
  xferFrom: 'File: downloaded by {0}, {1}',
  xferPreviewTitle: 'This file changes the following on this server ({0})',
  xferNothing: 'The file changes nothing on this server.',
  xferColSection: 'Section', xferColApi: 'Config API', xferColItem: 'What', xferColBefore: 'Now', xferColAfter: 'After',
  xferSkippedTitle: 'Left out of the file', xferProblemsTitle: 'This file cannot be applied as it is',
  xferFloor: 'Careful: the file relaxes attestation flags the production profile rejects ({0}). That needs a second admin\'s approval.',
  xferApply: 'Apply', xferCancel: 'Cancel',
  xferConfirm: 'Write {0} change(s) to this server? With two-person approval on, the request waits for a second admin.',
  xferDone: 'Settings imported.', xferDoneRestart: 'Settings imported. The server settings apply when the server restarts.',
  xferNotApplied: 'Not applied: {0}',
  xferServer: 'server',
  xferSection_server_settings: 'Server settings', 'xferSection_Config APIs': 'Config APIs', xferSection_pins: 'Pins',
  'xferSection_trust roots': 'Trust roots', 'xferSection_host lists': 'Host lists', 'xferSection_vault files': 'Vault files',
  xferSection_attestation: 'Attestation'
});

/** The file picked for an import (its text) and the preview the server answered; null when none. */
let transferFile = null;
let transferPreview = null;
let transferError = null;

function transferSection(name) {
  const key = 'xferSection_' + (name === 'server settings' ? 'server_settings' : name);
  const text = t(key);
  return text === key ? name : text;
}

function settingsTransferCard() {
  return `
    <div class="card" id="settings-transfer-card">
      <div class="card-head">
        <div class="card-title">${t('xferTitle')}</div>
        <div style="display:flex;gap:8px">
          <button class="btn btn-secondary btn-sm" id="settings-export-btn" data-action="exportSettings">${t('xferExport')}</button>
          <button class="btn btn-secondary btn-sm" id="settings-import-btn" data-action="clickFileInput" data-arg0="settings-import-file">${t('xferImport')}</button>
          <input type="file" id="settings-import-file" accept=".json,application/json" style="display:none" data-action-change="pickSettingsFile" data-event="1"/>
        </div>
      </div>
      <div class="card-hint">${esc(t('xferHint'))}</div>
      <div class="card-hint">${esc(t('xferImportHint'))}</div>
      <div id="settings-transfer-preview">${transferPreviewHtml()}</div>
    </div>`;
}

function transferPreviewHtml() {
  if (transferError) return `<div class="empty-msg" id="settings-import-error" style="color:var(--red)">${esc(t('xferRefused', transferError))}</div>`;
  const p = transferPreview;
  if (!p) return '';
  const changes = p.changes || [];
  const skipped = p.skipped || [];
  const problems = p.problems || [];
  const floor = Object.entries(p.floorLowered || {}).map(([s, flags]) => `${s}: ${flags.join(', ')}`).join('; ');
  const rows = changes.map(c => `
      <tr data-transfer-section="${esc(c.section)}">
        <td>${esc(transferSection(c.section))}</td>
        <td class="mono small">${esc(c.scope || t('xferServer'))}</td>
        <td class="mono small">${esc(c.item)}</td>
        <td class="mono small">${c.before == null ? '<span class="muted">—</span>' : esc(c.before)}</td>
        <td class="mono small">${c.after == null ? '<span class="muted">—</span>' : esc(c.after)}</td>
      </tr>`).join('');
  return `
    <div class="muted small" style="margin:8px 0">${esc(t('xferFrom', p.exportedBy || '?', (p.exportedAt || '').slice(0, 19).replace('T', ' ')))}</div>
    ${problems.length ? `<div class="card-title" style="margin:12px 0 6px;color:var(--red)">${t('xferProblemsTitle')}</div>
      <ul id="settings-import-problems">${problems.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
    ${floor ? `<div class="card-hint" style="color:var(--red)">${esc(t('xferFloor', floor))}</div>` : ''}
    <div class="card-title" style="margin:12px 0 6px">${esc(t('xferPreviewTitle', changes.length))}</div>
    ${changes.length ? `<table class="data-table" id="settings-import-diff">
        <thead><tr><th>${t('xferColSection')}</th><th>${t('xferColApi')}</th><th>${t('xferColItem')}</th><th>${t('xferColBefore')}</th><th>${t('xferColAfter')}</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>` : `<div class="muted" id="settings-import-nothing">${t('xferNothing')}</div>`}
    ${skipped.length ? `<div class="card-title" style="margin:12px 0 6px">${t('xferSkippedTitle')}</div>
      <ul id="settings-import-skipped">${skipped.map(s => `<li><span class="mono small">${esc(s.scope || t('xferServer'))} · ${esc(s.item)}</span> — ${esc(s.reason)}</li>`).join('')}</ul>` : ''}
    <div class="form-actions">
      <button class="btn btn-secondary" data-action="cancelSettingsImport">${t('xferCancel')}</button>
      <button class="btn btn-primary" id="settings-import-apply" data-action="applySettingsImport" ${changes.length && !problems.length ? '' : 'disabled'}>${t('xferApply')}</button>
    </div>`;
}

function drawTransferPreview() {
  const el = document.getElementById('settings-transfer-preview');
  if (el) el.innerHTML = transferPreviewHtml();
}

async function exportSettings() {
  const res = await apiFetch('/api/v1/settings/export');
  if (!res.ok) { toast(t('xferExportFailed', 'HTTP ' + res.status), 'error', 8000); return; }
  const blob = await res.blob();
  const match = /filename="?([^";]+)"?/.exec(res.headers.get('Content-Disposition') || '');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = match ? match[1] : 'pinvault-settings.json';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  toast(t('xferExported'), 'success', 5000);
}

async function pickSettingsFile(ev) {
  const file = ev.target.files && ev.target.files[0];
  ev.target.value = '';   // the same file can be picked again
  if (!file) return;
  transferFile = null; transferPreview = null; transferError = null;
  const el = document.getElementById('settings-transfer-preview');
  if (el) el.innerHTML = `<div class="loading">${t('xferReading')}</div>`;
  const text = await file.text();
  const res = await apiFetch('/api/v1/settings/import/preview', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: text
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    transferError = (body && (body.message || (body.details || []).join(' · '))) || ('HTTP ' + res.status);
  } else {
    transferFile = text;
    transferPreview = body;
  }
  drawTransferPreview();
}

function cancelSettingsImport() {
  transferFile = null; transferPreview = null; transferError = null;
  drawTransferPreview();
}

async function applySettingsImport() {
  if (!transferFile || !transferPreview) return;
  const count = (transferPreview.changes || []).length;
  if (!confirm(t('xferConfirm', count))) return;
  const res = await apiFetch('/api/v1/settings/import', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: transferFile
  });
  if (res.status === 202) { cancelSettingsImport(); return; }   // waits for a second admin (apiFetch said so)
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    if (!res.liveCheckHandled) toast(t('xferNotApplied', (body && (body.message || (body.details || []).join(' · '))) || res.status), 'error', 10000);
    return;
  }
  toast(t(body && body.settingsPendingRestart ? 'xferDoneRestart' : 'xferDone'), 'success', 6000);
  cancelSettingsImport();
  if (typeof renderSetupSection === 'function') renderSetupSection();
  if (typeof renderHostList === 'function') renderHostList();
}

