// Y07 — Ayar ve atestasyon kartının eskimesi (N8, 2026-11-09).
//
// Onay kartı onaylayana "bu değişiklik şunu şundan şuna çevirir" der. Kart
// yazıldıktan sonra aynı şey başka bir istekle değişirse kart artık doğruyu
// söylemez: onaylayan "7200 → 3600" görür, sunucu başka bir değerin üstüne
// yazar. Pin'ler için kart pin setinin parmak izini taşıyor (Y03'te kanıtlı);
// sunucu ayarları ve atestasyon politikası kartları taşımıyordu.
//
// Düzeltmeden sonra bu kartlar da dayandıkları durumun anahtarını taşıyor
// (`stateKey`): onay anında kart yeniden hesaplanır, anahtar değiştiyse istek
// "stale" olur ve 409 ile reddedilir; denetimde change_stale.
//
// 2026-11-12: vault yüklemesi de (bootstrap sertifikası, port başlatma ve cihaz
// anahtarı silme ile birlikte) dayandığı şeyin parmak izini taşıyor
// (`stateRefs`). Bulgu: politika verilmeden yüklenen içerik dosyanın o anki
// politikasını alır; kart "erişim: token" derken araya giren "herkese açık"
// onayıyla gizli içerik açık dosyaya iniyordu.
//
// 2026-12-17: vault tokenı isteği ve ayar aktarımı da kartta gösterdikleri dosyaya
// bağlı. Bulgular: (1) token isteği onaylandıktan sonra 24 saat içinde isteyen
// tarafından çalıştırılır; arada dosya silinip aynı adla başka bir içerik
// yüklenirse onay yeni dosyaya token basıyordu, olmayan bir dosya için de onay
// alınabiliyordu. (2) Bir kasa dosyasını herkese açan ayar aktarımı, onay
// beklerken dosyaya yüklenen yeni (gizli) içeriği de açıyordu. Şimdi kart
// dosyanın sürümünü gösteriyor; sürüm değiştiyse token isteği çalıştırılırken,
// aktarım onaylanırken 409 ile eskiyor.
//
// Aynı gün (tarama): kayıt tokenı ve sertifika üretme kartları kimlik adı ne olursa
// olsun "yeni bir kimlik" diyordu ve onayla çalıştırma arasında hiçbir şey
// karşılaştırılmıyordu. Ad etkin bir kimliğe aitse token onun yerine kayıt hakkı
// verir; kart artık bunu söylüyor, kimlik arada değiştiyse istek eskiyor.
//
// Senaryo: alice aynı ayar için iki istek açar; bob ikincisini onaylar, ilki
// eskir. Aynısı atestasyon politikasında ve bir vault dosyasında (yeni içerik
// isteği, araya giren politika değişikliği). Sonunda değerler eski haline döner
// (ayar: sunucunun varsayılanına; politika: başlangıçtaki değere; dosya
// silinir). Telefon gerekmez.
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const hostApi = require('../lib/hostApi');
const hostControl = require('../lib/hostControl');
const { keys, adminKeysEnv } = require('../lib/admins');
const env = require('../lib/env');

const SETTING = 'CONFIG_TTL_SECONDS';
const POLICY_PATH = `/api/v1/config-apis/${env.VAULT_API}/attestation/policy`;
const VAULT_KEY = 'e2e-y07-gizli.txt';
const VAULT_PATH = `/api/v1/config-apis/${env.VAULT_API}/vault/${VAULT_KEY}`;
const TOKEN_KEY = 'e2e-y07-tokenli.txt';
const TOKEN_FILE_PATH = `/api/v1/config-apis/${env.VAULT_API}/vault/${TOKEN_KEY}`;
const TOKEN_DEVICE = 'e2e-y07-cihaz';
const NEW_CLIENT_ID = `e2e-y07-kimlik-${Date.now()}`;

/** alice'in isteği: 202 beklenir, değişiklik isteğinin kimliği döner. */
async function aliceAsks(pathname, body) {
  const r = await hostApi.api(pathname, { method: 'PUT', body, key: keys.alice });
  return { status: r.status, id: r.json && r.json.changeRequestId, text: r.text };
}

async function savedSetting() {
  const r = await hostApi.api('/api/v1/server-settings', { key: keys.bob });
  return (r.json.settings.find((s) => s.key === SETTING) || {}).saved ?? null;
}

async function policyTtl() {
  const r = await hostApi.api(POLICY_PATH, { key: keys.bob });
  return r.json.tokenTtlSeconds;
}

test('Web+Terminal: ayar, atestasyon ve vault kartı eskiyor — aynı şeye iki istek açılıp biri onaylanınca diğeri 409 "stale" ile reddediliyor; vault tokenı ve ayar aktarımı kartın gösterdiği dosyaya bağlı', async ({}, testInfo) => {
  test.setTimeout(12 * 60 * 1000);
  const created = [];
  let overridden = false;
  let settingTouched = false;
  let vaultTouched = false;
  let tokenFileTouched = false;
  let identityTouched = false;
  let originalTtl;

  /** alice ister (202), bob onaylar; onayın cevabını döndürür. */
  async function askedAndApproved(pathname, options) {
    const asked = await hostApi.api(pathname, { key: keys.alice, ...options });
    const id = asked.json && asked.json.changeRequestId;
    expect(asked.status, `${options.method} ${pathname}: ${asked.text.slice(0, 200)}`).toBe(202);
    created.push(id);
    const ok = await hostApi.approveChange(id, keys.bob);
    created.splice(created.indexOf(id), 1);
    expect(ok.status, `#${id} onayı: ${ok.text.slice(0, 200)}`).toBe(200);
    return { id, ok };
  }

  const vaultFile = async (key) => {
    const files = await hostApi.vaultFiles(env.VAULT_API);
    const found = (Array.isArray(files) ? files : files.files || []).find((f) => f.key === key);
    // Liste sürümü metin olarak verir.
    return found ? { ...found, version: Number(found.version) } : null;
  };
  const uploadTokenFile = (content) =>
    askedAndApproved(`${TOKEN_FILE_PATH}?policy=token&encryption=plain`, { method: 'PUT', rawBody: content });
  const cardOfPending = async (id) => {
    const pending = await hostApi.changeRequests('pending', keys.bob);
    return JSON.stringify(pending.find((c) => c.id === id) || {});
  };
  const staleAudit = async (id) => {
    const audit = await hostApi.auditLog({ action: 'change_stale', limit: 10, key: keys.bob });
    return audit.entries.find((e) => (e.summary || '').includes(`#${id}`));
  };

  /** İkinci isteği onaylar, ilkini onaylamayı dener; kanıt satırlarını döndürür. */
  async function raceTwo(label, first, second, readValue) {
    const a = await aliceAsks(first.path, first.body);
    const b = await aliceAsks(second.path, second.body);
    for (const x of [a, b]) if (x.id) created.push(x.id);
    const pending = await hostApi.changeRequests('pending', keys.bob);
    const cardOf = (id) => (pending.find((c) => c.id === id) || {}).summary || '(yok)';
    const okSecond = await hostApi.approveChange(b.id, keys.bob);
    const value = await readValue();
    const staleFirst = await hostApi.approveChange(a.id, keys.bob);
    const valueAfter = await readValue();
    const history = await hostApi.changeRequests('stale', keys.bob);
    const audit = await hostApi.auditLog({ action: 'change_stale', limit: 5, key: keys.bob });
    const staleEntry = audit.entries.find((e) => (e.summary || '').includes(`#${a.id}`));
    for (const id of [a.id, b.id]) created.splice(created.indexOf(id), 1);
    await attachText(
      testInfo,
      `${label}: iki istek, biri onaylanıyor, diğeri eskiyor`,
      [
        `alice PUT ${first.path} ${JSON.stringify(first.body)} → HTTP ${a.status} (#${a.id})`,
        `  kart: ${cardOf(a.id)}`,
        `alice PUT ${second.path} ${JSON.stringify(second.body)} → HTTP ${b.status} (#${b.id})`,
        `  kart: ${cardOf(b.id)}`,
        '',
        `bob onaylar #${b.id} → HTTP ${okSecond.status}; değer şimdi ${value}`,
        `bob onaylar #${a.id} → HTTP ${staleFirst.status} ${staleFirst.text.trim().slice(0, 200)}`,
        `değer sonra: ${valueAfter}`,
        '',
        `GET /api/v1/change-requests?status=stale → ${history.some((c) => c.id === a.id) ? `#${a.id} stale` : `#${a.id} listede yok`}`,
        `denetim change_stale: ${staleEntry ? `#${staleEntry.id} ${staleEntry.actor} — ${staleEntry.summary}` : '(kayıt yok)'}`,
      ].join('\n'),
    );
    return { a, b, okSecond, staleFirst, value, valueAfter, history, staleEntry };
  }

  try {
    await test.step('Sunucu: ADMIN_KEYS (alice, bob) + PIN_CHANGE_APPROVALS=2', async () => {
      // Önceki bir koşudan kalan dosya (onay kapalıyken, paylaşılan anahtarla).
      await hostApi.deleteVaultFile(env.VAULT_API, VAULT_KEY);
      await hostApi.deleteVaultFile(env.VAULT_API, TOKEN_KEY);
      await hostControl.setEnv({ ADMIN_KEYS: adminKeysEnv(), PIN_CHANGE_APPROVALS: '2' });
      overridden = true;
      const leftovers = await hostApi.changeRequests('pending', keys.bob);
      for (const cr of leftovers) await hostApi.rejectChange(cr.id, 'E2E: önceki koşudan kalan istek', keys.bob);
      expect((await hostApi.adminMe(keys.alice)).approvalsRequired).toBe(2);
      expect(await savedSetting()).toBeNull();
      originalTtl = await policyTtl();
    });

    await test.step(`Sunucu ayarı: alice ${SETTING}=7200 ve sonra =3600 ister; bob 3600'ü onaylar → 7200 isteği eskiyor (409), değer 3600'de kalıyor`, async () => {
      settingTouched = true;
      const r = await raceTwo(
        'Sunucu ayarı',
        { path: '/api/v1/server-settings', body: { values: { [SETTING]: '7200' } } },
        { path: '/api/v1/server-settings', body: { values: { [SETTING]: '3600' } } },
        savedSetting,
      );
      expect(r.a.status).toBe(202);
      expect(r.b.status).toBe(202);
      expect(r.okSecond.status).toBe(200);
      expect(r.value).toBe('3600');
      expect(r.staleFirst.status).toBe(409);
      expect(r.valueAfter).toBe('3600');
      expect(r.history.some((c) => c.id === r.a.id)).toBe(true);
      expect(r.staleEntry).toBeTruthy();
    });

    await test.step('Atestasyon politikası: alice token ömrünü (eski + 1) ve (eski + 2) saniye ister; bob ikinciyi onaylar → ilki eskiyor (409)', async () => {
      const r = await raceTwo(
        'Atestasyon politikası',
        { path: POLICY_PATH, body: { tokenTtlSeconds: originalTtl + 1 } },
        { path: POLICY_PATH, body: { tokenTtlSeconds: originalTtl + 2 } },
        policyTtl,
      );
      expect(r.a.status).toBe(202);
      expect(r.b.status).toBe(202);
      expect(r.okSecond.status).toBe(200);
      expect(r.value).toBe(originalTtl + 2);
      expect(r.staleFirst.status).toBe(409);
      expect(r.valueAfter).toBe(originalTtl + 2);
      expect(r.staleEntry).toBeTruthy();
    });

    await test.step(`Vault dosyası: alice ${VAULT_KEY}'e yeni içerik yükler (kart "erişim: token"), dosya bu arada herkese açık yapılır → yükleme eskiyor (409), gizli içerik açık dosyaya inmiyor`, async () => {
      const upload = (content) =>
        hostApi.api(VAULT_PATH, { method: 'PUT', key: keys.alice, rawBody: content, headers: { 'Content-Type': 'application/octet-stream' } });
      const first = await upload('v1-genel');
      if (first.json && first.json.changeRequestId) created.push(first.json.changeRequestId);
      vaultTouched = true;
      const firstOk = await hostApi.approveChange(first.json.changeRequestId, keys.bob);
      created.splice(created.indexOf(first.json.changeRequestId), 1);

      const secret = await upload('v2-GIZLI');
      const secretId = secret.json && secret.json.changeRequestId;
      if (secretId) created.push(secretId);
      const policy = await hostApi.api(`${VAULT_PATH}/policy`, {
        method: 'PUT', key: keys.alice, body: { access_policy: 'public', encryption: 'plain' },
      });
      const policyId = policy.json && policy.json.changeRequestId;
      if (policyId) created.push(policyId);
      const pending = await hostApi.changeRequests('pending', keys.bob);
      const cardOf = (id) => (pending.find((c) => c.id === id) || {}).summary || '(yok)';
      const policyOk = await hostApi.approveChange(policyId, keys.bob);
      const fileNow = async () => {
        const files = await hostApi.vaultFiles(env.VAULT_API);
        return (Array.isArray(files) ? files : files.files || []).find((f) => f.key === VAULT_KEY) || {};
      };
      const afterPolicy = await fileNow();
      const late = await hostApi.approveChange(secretId, keys.bob);
      for (const id of [secretId, policyId]) created.splice(created.indexOf(id), 1);
      const file = await fileNow();
      await attachText(
        testInfo,
        'Vault dosyası: yükleme ve politika değişikliği yarışı',
        [
          `alice PUT ${VAULT_PATH} "v1-genel" → #${first.json.changeRequestId}, bob onaylar → HTTP ${firstOk.status}`,
          `alice PUT ${VAULT_PATH} "v2-GIZLI" → HTTP ${secret.status} (#${secretId})`,
          `  kart: ${cardOf(secretId)}`,
          `alice PUT ${VAULT_PATH}/policy public → HTTP ${policy.status} (#${policyId})`,
          `  kart: ${cardOf(policyId)}`,
          '',
          `bob onaylar #${policyId} → HTTP ${policyOk.status}`,
          `bob onaylar #${secretId} → HTTP ${late.status} ${late.text.trim().slice(0, 220)}`,
          '',
          `politika onayından sonra: v${afterPolicy.version}, erişim ${afterPolicy.access_policy} (politika değişikliği sürümü artırır)`,
          `geç onaydan sonra      : v${file.version}, erişim ${file.access_policy} — gizli içerik inmedi`,
        ].join('\n'),
      );
      expect(secret.status).toBe(202);
      expect(cardOf(secretId)).toContain('access token');
      expect(policyOk.status).toBe(200);
      expect(late.status).toBe(409);
      expect(afterPolicy.access_policy).toBe('public');
      expect(file.version).toBe(afterPolicy.version);
    });

    await test.step(`Vault tokenı: olmayan dosya için onay istenmiyor (404); ${TOKEN_KEY} için onaylanan token isteği, dosya silinip yeniden yüklenince çalıştırılamıyor (409), yeni istek yeni sürümü gösteriyor`, async () => {
      const tokenBody = { deviceId: TOKEN_DEVICE };
      const askToken = (key = TOKEN_KEY) =>
        hostApi.api(`/api/v1/config-apis/${env.VAULT_API}/vault/${key}/tokens`, { method: 'POST', key: keys.alice, body: tokenBody });

      const pendingBefore = (await hostApi.changeRequests('pending', keys.bob)).length;
      const missing = await askToken('e2e-y07-olmayan-dosya.txt');
      const pendingAfter = (await hostApi.changeRequests('pending', keys.bob)).length;

      tokenFileTouched = true;
      await uploadTokenFile('v1-eski-icerik');
      const v1 = await vaultFile(TOKEN_KEY);
      const asked = await askToken();
      const askedId = asked.json && asked.json.changeRequestId;
      if (askedId) created.push(askedId);
      const card = await cardOfPending(askedId);
      const approved = await hostApi.approveChange(askedId, keys.bob);

      // Onay ile çalıştırma arasında: dosya silinir, aynı adla başka bir içerik yüklenir.
      await askedAndApproved(TOKEN_FILE_PATH, { method: 'DELETE' });
      await uploadTokenFile('v2-GIZLI-icerik');
      const v2 = await vaultFile(TOKEN_KEY);

      const run = await askToken();
      created.splice(created.indexOf(askedId), 1);
      const staleList = await hostApi.changeRequests('stale', keys.bob);
      const staleEntry = await staleAudit(askedId);

      // Yeniden istenir: kart yeni sürümü gösterir, onaylanır, bu kez çalışır.
      const again = await askToken();
      const againId = again.json && again.json.changeRequestId;
      if (againId) created.push(againId);
      const cardAgain = await cardOfPending(againId);
      const approvedAgain = await hostApi.approveChange(againId, keys.bob);
      const runAgain = await askToken();
      created.splice(created.indexOf(againId), 1);
      const minted = Boolean(runAgain.json && typeof runAgain.json.token === 'string' && runAgain.json.token.length > 0);

      await attachText(
        testInfo,
        'Vault tokenı: onay, kartın gösterdiği dosya için',
        [
          `alice POST …/vault/e2e-y07-olmayan-dosya.txt/tokens → HTTP ${missing.status} ${missing.text.trim().slice(0, 160)}`,
          `  bekleyen istek sayısı: ${pendingBefore} → ${pendingAfter}`,
          '',
          `dosya yüklendi: v${v1 && v1.version}, erişim ${v1 && v1.access_policy}`,
          `alice POST …/vault/${TOKEN_KEY}/tokens → HTTP ${asked.status} (#${askedId})`,
          `  kart: ${(JSON.parse(card).summary || '(yok)')}`,
          `bob onaylar #${askedId} → HTTP ${approved.status} ${approved.json ? approved.json.status : ''}`,
          '',
          `dosya silindi ve yeniden yüklendi: v${v2 && v2.version}`,
          `alice aynı isteği çalıştırır → HTTP ${run.status} ${run.text.trim().slice(0, 220)}`,
          `GET /api/v1/change-requests?status=stale → ${staleList.some((c) => c.id === askedId) ? `#${askedId} stale` : `#${askedId} listede yok`}`,
          `denetim change_stale: ${staleEntry ? `#${staleEntry.id} ${staleEntry.actor} — ${staleEntry.summary}` : '(kayıt yok)'}`,
          '',
          `alice yeniden ister → HTTP ${again.status} (#${againId})`,
          `  kart: ${(JSON.parse(cardAgain).summary || '(yok)')}`,
          `bob onaylar → HTTP ${approvedAgain.status}; alice çalıştırır → HTTP ${runAgain.status}, token ${minted ? 'verildi (burada gösterilmez)' : 'YOK'}`,
        ].join('\n'),
      );
      expect(missing.status).toBe(404);
      expect(missing.text).toContain('vault_file_not_found');
      expect(pendingAfter).toBe(pendingBefore);
      expect(asked.status).toBe(202);
      expect(card).toContain(`v${v1.version}`);
      expect(approved.json.status).toBe('approved');
      expect(v2.version).toBeGreaterThan(v1.version);
      expect(run.status).toBe(409);
      expect(run.text).toContain('change_stale');
      expect(run.text).not.toContain('"token"');
      expect(staleList.some((c) => c.id === askedId)).toBe(true);
      expect(staleEntry).toBeTruthy();
      expect(again.status).toBe(202);
      expect(cardAgain).toContain(`v${v2.version}`);
      expect(runAgain.status).toBe(200);
      expect(minted).toBe(true);
    });

    await test.step(`Ayar aktarımı: ${TOKEN_KEY} dosyasını herkese açan aktarım onay beklerken dosyaya yeni içerik yüklenir → aktarım eskiyor (409), dosya token'lı kalıyor`, async () => {
      const exported = (await hostApi.api('/api/v1/settings/export', { key: keys.bob })).json;
      const here = (exported.configApis || []).find((a) => a.id === env.VAULT_API);
      const before = await vaultFile(TOKEN_KEY);
      const file = {
        format: 'pinvault-settings',
        formatVersion: 1,
        configApis: [{
          id: here.id, port: here.port, mode: here.mode,
          vaultFiles: [{ key: TOKEN_KEY, accessPolicy: 'public', encryption: 'plain' }],
        }],
      };
      const asked = await hostApi.api('/api/v1/settings/import', { method: 'POST', key: keys.alice, rawBody: JSON.stringify(file) });
      const importId = asked.json && asked.json.changeRequestId;
      if (importId) created.push(importId);
      const card = await cardOfPending(importId);

      await uploadTokenFile('v3-COK-GIZLI-icerik');
      const moved = await vaultFile(TOKEN_KEY);

      const late = await hostApi.approveChange(importId, keys.bob);
      created.splice(created.indexOf(importId), 1);
      const after = await vaultFile(TOKEN_KEY);
      const staleList = await hostApi.changeRequests('stale', keys.bob);
      const staleEntry = await staleAudit(importId);
      const versionOnCard = `v${before.version}: token, plain`;
      await attachText(
        testInfo,
        'Ayar aktarımı: açtığı dosya arada yeniden yüklendi',
        [
          `dosya: v${before.version}, erişim ${before.access_policy}`,
          `alice POST /api/v1/settings/import (${TOKEN_KEY} → public) → HTTP ${asked.status} (#${importId})`,
          `  kartta "${versionOnCard}": ${card.includes(versionOnCard) ? 'var' : 'YOK'}`,
          `dosyaya yeni içerik yüklendi (alice ister, bob onaylar): v${moved.version}, erişim ${moved.access_policy}`,
          '',
          `bob aktarımı onaylar #${importId} → HTTP ${late.status} ${late.text.trim().slice(0, 220)}`,
          `dosya sonra: v${after.version}, erişim ${after.access_policy}`,
          `GET /api/v1/change-requests?status=stale → ${staleList.some((c) => c.id === importId) ? `#${importId} stale` : `#${importId} listede yok`}`,
          `denetim change_stale: ${staleEntry ? `#${staleEntry.id} ${staleEntry.actor} — ${staleEntry.summary}` : '(kayıt yok)'}`,
        ].join('\n'),
      );
      expect(asked.status).toBe(202);
      expect(card).toContain(versionOnCard);
      expect(moved.version).toBeGreaterThan(before.version);
      expect(late.status).toBe(409);
      expect(after.access_policy).toBe('token');
      expect(after.version).toBe(moved.version);
      expect(staleList.some((c) => c.id === importId)).toBe(true);
    });

    await test.step(`Kayıt tokenı: ${NEW_CLIENT_ID} için onaylanan token isteği, o adla bir kimlik oluşunca çalıştırılamıyor (409); yeni kart "etkin kimlik" diyor`, async () => {
      const askToken = () =>
        hostApi.api('/api/v1/enrollment-tokens/generate', { method: 'POST', key: keys.alice, body: { clientId: NEW_CLIENT_ID } });
      // Sunucunun ürettiği P12: cevabı ikili, yalnızca durum kodu okunur. İki gönderim birebir aynı olmalı.
      const makeCert = () =>
        hostApi.api('/api/v1/client-certs/generate', {
          method: 'POST', key: keys.alice, body: { clientId: NEW_CLIENT_ID }, headers: { 'X-PinVault-Features': 'p12password' },
        });

      const asked = await askToken();
      const askedId = asked.json && asked.json.changeRequestId;
      if (askedId) created.push(askedId);
      const card = await cardOfPending(askedId);
      const approved = await hostApi.approveChange(askedId, keys.bob);

      // Onay ile çalıştırma arasında: aynı adla bir kimlik oluşur (alice ister, bob onaylar, alice çalıştırır).
      identityTouched = true;
      const certAsked = await makeCert();
      const certId = certAsked.json && certAsked.json.changeRequestId;
      if (certId) created.push(certId);
      const certApproved = await hostApi.approveChange(certId, keys.bob);
      const certRun = await makeCert();
      if (certId) created.splice(created.indexOf(certId), 1);
      const identity = (await hostApi.api('/api/v1/client-certs', { key: keys.bob })).json.find((c) => c.id === NEW_CLIENT_ID);

      const run = await askToken();
      created.splice(created.indexOf(askedId), 1);
      const staleList = await hostApi.changeRequests('stale', keys.bob);
      const staleEntry = await staleAudit(askedId);
      const minted = (await hostApi.api('/api/v1/enrollment-tokens', { key: keys.bob })).json.filter((t) => t.clientId === NEW_CLIENT_ID);

      const again = await askToken();
      const againId = again.json && again.json.changeRequestId;
      if (againId) created.push(againId);
      const cardAgain = await cardOfPending(againId);
      const rejected = againId ? await hostApi.rejectChange(againId, 'E2E: kartı görmek için açıldı', keys.bob) : { status: 0 };
      if (againId) created.splice(created.indexOf(againId), 1);

      await attachText(
        testInfo,
        'Kayıt tokenı: onay, kartın gösterdiği kimlik için',
        [
          `alice POST /api/v1/enrollment-tokens/generate {"clientId":"${NEW_CLIENT_ID}"} → HTTP ${asked.status} (#${askedId})`,
          `  kart: ${JSON.parse(card).summary || '(yok)'}`,
          `bob onaylar #${askedId} → HTTP ${approved.status} ${approved.json ? approved.json.status : ''}`,
          '',
          `aynı adla sertifika: alice ister → HTTP ${certAsked.status} (#${certId}), bob onaylar → HTTP ${certApproved.status}, alice çalıştırır → HTTP ${certRun.status}`,
          `sunucuda ${NEW_CLIENT_ID}: ${identity ? (identity.revoked ? 'iptal edilmiş' : 'etkin kimlik') : 'yok'}`,
          '',
          `alice token isteğini çalıştırır → HTTP ${run.status} ${run.text.trim().slice(0, 220)}`,
          `GET /api/v1/change-requests?status=stale → ${staleList.some((c) => c.id === askedId) ? `#${askedId} stale` : `#${askedId} listede yok`}`,
          `denetim change_stale: ${staleEntry ? `#${staleEntry.id} ${staleEntry.actor} — ${staleEntry.summary}` : '(kayıt yok)'}`,
          `bu ad için basılmış token sayısı: ${minted.length}`,
          '',
          `alice yeniden ister → HTTP ${again.status} (#${againId})`,
          `  kart: ${JSON.parse(cardAgain).summary || '(yok)'}`,
          `bob reddeder → HTTP ${rejected.status}`,
        ].join('\n'),
      );
      expect(asked.status).toBe(202);
      expect(card).not.toContain('active identity');
      expect(approved.json.status).toBe('approved');
      expect(certRun.status, 'sertifika üretilmeli (sunucu P12 veriyor)').toBe(200);
      expect(identity && !identity.revoked).toBe(true);
      expect(run.status).toBe(409);
      expect(run.text).toContain('change_stale');
      expect(staleList.some((c) => c.id === askedId)).toBe(true);
      expect(staleEntry).toBeTruthy();
      expect(minted.length).toBe(0);
      expect(again.status).toBe(202);
      expect(cardAgain).toContain('active identity');
    });

    await test.step('Geri alma: ayar varsayılana, politika eski değerine döner (alice ister, bob onaylar)', async () => {
      const s = await aliceAsks('/api/v1/server-settings', { values: { [SETTING]: null } });
      if (s.id) created.push(s.id);
      const sOk = await hostApi.approveChange(s.id, keys.bob);
      const p = await aliceAsks(POLICY_PATH, { tokenTtlSeconds: originalTtl });
      if (p.id) created.push(p.id);
      const pOk = await hostApi.approveChange(p.id, keys.bob);
      for (const id of [s.id, p.id]) created.splice(created.indexOf(id), 1);
      settingTouched = false;
      const saved = await savedSetting();
      const ttl = await policyTtl();
      await attachText(testInfo, 'Geri alma', `ayar → HTTP ${sOk.status}, kayıtlı ${SETTING}: ${saved ?? '(varsayılan)'}\npolitika → HTTP ${pOk.status}, tokenTtlSeconds: ${ttl}`);
      expect(saved).toBeNull();
      expect(ttl).toBe(originalTtl);
    });
  } finally {
    for (const id of created) {
      try {
        await hostApi.rejectChange(id, 'E2E temizliği: senaryo yarıda kaldı', keys.bob);
      } catch {
        /* ortam aşağıda sıfırlanır */
      }
    }
    if (overridden) {
      // Yarıda kaldıysa kaydedilmiş ayar ve politika, onay kapandıktan sonra paylaşılan anahtarla geri alınır
      // (kayıtlı ayar bir sonraki açılışta uygulanırdı).
      await hostControl.resetEnv();
      if (settingTouched) {
        await hostApi.api('/api/v1/server-settings', { method: 'PUT', body: { values: { [SETTING]: null } } });
        // Bu açılış kayıtlı değerle başladı: varsayılanla bir kez daha başlatılır.
        await hostControl.resetEnv();
      }
      if (originalTtl !== undefined && (await hostApi.api(POLICY_PATH)).json.tokenTtlSeconds !== originalTtl) {
        await hostApi.api(POLICY_PATH, { method: 'PUT', body: { tokenTtlSeconds: originalTtl } });
      }
      if (vaultTouched) await hostApi.deleteVaultFile(env.VAULT_API, VAULT_KEY);
      if (tokenFileTouched) await hostApi.deleteVaultFile(env.VAULT_API, TOKEN_KEY);
      if (identityTouched) await hostApi.retireClientIdentity(NEW_CLIENT_ID);
    }
  }
});
