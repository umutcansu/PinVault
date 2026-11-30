// X01 — Tam sertleştirilmiş stack (tüm savunma ve yönetişim katmanları aynı anda).
//
// Kişisel yönetici anahtarları (alice/bob) + iki kişi onayı (PIN_CHANGE_APPROVALS=2) +
// imza önbelleği (CONFIG_SIGNATURE_CACHE=true) + canlı sertifika kontrolü
// (PIN_LIVE_CHECK=enforce) + mTLS + Vault (public ve token_mtls) + atestasyon
// politikası + mock host token zorunluluğu aynı anda açıkken uçtan uca akış:
//
//   • alice canlı sertifika kontrolünden geçmeyen pin listesini öneremiyor (istek anında 422, onaya düşmez),
//   • alice geçerli pin değişikliği öneriyor → 202 bekliyor (telefon eski
//     sürümde kalıyor, imza önbelleği etkilenmiyor),
//   • bob onaylayınca önbellek hemen yeni imzayı üretiyor, telefon yeni sürümü
//     alıyor, atestasyon geçip mock host token'ı kabul ediyor, mTLS + her iki
//     vault dosyası çalışıyor ve dashboard kartları tutarlı durumu gösteriyor.
//
// Ana host üzerinde koşar; ortam finally'de fixture'dan ÖNCE sıfırlanır.
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const { Dashboard } = require('../lib/dashboard');
const hostApi = require('../lib/hostApi');
const hostControl = require('../lib/hostControl');
const secureVault = require('../lib/secureVault');
const { keys, adminKeysEnv } = require('../lib/admins');
const env = require('../lib/env');

const POLICY_PATH = `/api/v1/config-apis/${env.VAULT_API}/attestation/policy`;
const HOST_MAP = 'mock-tls.sample=127.0.0.1:8443;mock-mtls.sample=127.0.0.1:8444';
const FLAGS_KEY = env.VAULT_KEYS.flags;
const SECRET_KEY = env.VAULT_KEYS.secret;

test('X01 — Tam sertleştirilmiş stack: iki kişi onayı + imza önbelleği + canlı kontrol + mTLS + Vault + atestasyon aynı anda', async ({
  app,
  device,
  dashboard,
  browser,
  run,
}, testInfo) => {
  test.setTimeout(25 * 60 * 1000);
  const stamp = Date.now();
  const sv = { clientId: `x01-cihaz-${stamp}` };
  const backupPin = hostApi.randomPin();
  const publicBody = JSON.stringify({ stack: 'hardened', ts: stamp });
  const secretBody = `x01-gizli-${stamp}`;
  const createdCrs = [];

  let originalPolicy = null;
  let overridden = false;
  let alice = null;
  let bob = null;
  let v0;
  let crId;
  let cacheBefore;

  try {
    await test.step('Hazırlık: atestasyon politikası, mTLS kaydı ve Vault (public + token_mtls) dosyaları kurulur', async () => {
      originalPolicy = (await hostApi.api(POLICY_PATH)).json;
      expect(originalPolicy && originalPolicy.flags, 'atestasyon politikası okunamadı').toBeTruthy();
      const putPolicy = await hostApi.api(POLICY_PATH, {
        method: 'PUT',
        body: {
          ...originalPolicy,
          revealReasons: true,
          flags: {
            ...originalPolicy.flags,
            rooted: 'warn',
            emulator: 'warn',
            debuggable: 'warn',
            unknown_installer: 'warn',
            adb_enabled: 'ignore',
            software_key: 'warn',
            key_unattested: 'warn',
          },
        },
      });
      expect(putPolicy.status, putPolicy.text).toBe(200);

      await secureVault.prepare({ app, device, dashboard }, sv, { screenLock: true });

      await dashboard.uploadVaultText(env.VAULT_API, FLAGS_KEY, publicBody, {
        policy: 'public',
        encryption: 'plain',
      });
      await dashboard.uploadVaultText(env.SECURE_VAULT_API, SECRET_KEY, secretBody, {
        policy: 'token_mtls',
        encryption: 'user_auth',
      });

      await app.openVault();
      const deviceId = app.deviceId();
      const secretToken = await dashboard.generateVaultToken(env.SECURE_VAULT_API, SECRET_KEY, deviceId);
      await app.saveVaultToken(secretToken, SECRET_KEY);
      await app.backToMain();
    });

    await test.step('Sunucu: tüm sertleştirilmiş bayraklar aynı anda açılır; alice ve bob iki ayrı tarayıcı oturumunda', async () => {
      await hostControl.setEnv({
        ADMIN_KEYS: adminKeysEnv(),
        PIN_CHANGE_APPROVALS: '2',
        CONFIG_SIGNATURE_CACHE: 'true',
        PIN_LIVE_CHECK: 'enforce',
        LIVE_CHECK_HOST_MAP: HOST_MAP,
        MOCK_HOST_REQUIRE_TOKEN: 'true',
      });
      overridden = true;

      const leftovers = await hostApi.changeRequests('pending', keys.bob);
      for (const cr of leftovers) {
        await hostApi.rejectChange(cr.id, 'E2E temizliği: önceki koşudan kalan istek', keys.bob);
      }

      alice = await Dashboard.openAs(browser, testInfo, keys.alice);
      bob = await Dashboard.openAs(browser, testInfo, keys.bob);

      expect(await alice.adminName()).toBe('alice');
      expect(await bob.adminName()).toBe('bob');
      const badges = await alice.adminBadges();
      const signing = await hostApi.signingStatus(keys.alice);
      await alice.snap('tam sertleştirilmiş stack: alice kimlik ve koruma rozetleri');
      await attachText(
        testInfo,
        'Sertleştirilmiş ortam durumu',
        [
          `rozetler: ${badges.join(', ')}`,
          `cacheEnabled=${signing.cache.cacheEnabled}, signaturesProduced=${signing.cache.signaturesProduced}`,
        ].join('\n'),
      );
      expect(badges).toContain('2 kişi onayı');
      expect(badges).toContain('Canlı kontrol: zorunlu');
      expect(signing.cache.cacheEnabled).toBe(true);
    });

    await test.step('Web (alice): onay + canlı kontrol birlikte — canlı olmayan pin istek anında 422 alır, onaya hiç düşmez, pinler değişmez', async () => {
      const cfg = await hostApi.getConfig();
      const beforeMockPins = cfg.pins.find((p) => p.hostname === env.MOCK_TLS_HOST).sha256;
      const pendingBefore = (await hostApi.changeRequests('pending', keys.bob)).length;
      const badPins = cfg.pins.map((p) =>
        p.hostname === env.MOCK_TLS_HOST ? { ...p, sha256: [hostApi.randomPin(), hostApi.randomPin()] } : p,
      );
      const res = await hostApi.api(`/api/v1/certificate-config?configApiId=${env.VAULT_API}`, {
        method: 'PUT',
        key: keys.alice,
        body: { version: 0, pins: badPins, forceUpdate: false },
      });
      // İki kişi onayı + canlı kontrol: kapı uygulanamayacak isteği bob'a sormadan reddeder
      // (önceden 202 alır, bob onaylayınca replay 422 ile düşerdi).
      expect(res.status, res.text).toBe(422);
      expect(res.json && res.json.liveCheck, 'pin düzenleyicinin 422 gövdesi (liveCheck)').toBeTruthy();
      expect((await hostApi.changeRequests('pending', keys.bob)).length, 'onaya istek düşmedi').toBe(pendingBefore);

      const afterBad = await hostApi.getConfig();
      expect(afterBad.pins.find((p) => p.hostname === env.MOCK_TLS_HOST).sha256).toEqual(beforeMockPins);
      await attachText(
        testInfo,
        'Onay + Canlı Kontrol (istek anında 422)',
        `HTTP ${res.status}, bekleyen istek sayısı değişmedi (${pendingBefore}), ${env.MOCK_TLS_HOST} pin'leri aynı`,
      );
    });

    await test.step('Web (alice) + Mobil: geçerli pin değişikliği → 202 bekliyor; telefon eski sürümde ve imza önbelleği etkilenmedi', async () => {
      // Önbelleği ısıt ki sonraki yenileme sırasında imza sayacının artmadığı net görülsün.
      const warmStatus = await app.refreshConfig();
      expect(warmStatus).toContain('Config güncel');

      await alice.openHostIn(env.VAULT_API, TARGET_HOST);
      v0 = await alice.version();
      cacheBefore = (await hostApi.signingStatus(keys.alice)).cache;

      const response = alice.page.waitForResponse(
        (r) => r.url().includes('/api/v1/certificate-config') && r.request().method() === 'PUT',
        { timeout: 30_000 },
      );
      await alice.setPins(TARGET_HOST, [...run.goodPins, backupPin], { expectSaved: false });
      const res = await response;
      expect(res.status()).toBe(202);
      const body = JSON.parse(await res.text());
      expect(body.pendingApproval).toBe(true);
      crId = body.changeRequestId;
      createdCrs.push(crId);
      await alice.snapWithToast(`alice: #${crId} onay bekliyor; ${TARGET_HOST} hâlâ v${v0}`);

      const phoneStatus = await app.refreshConfig();
      expect(phoneStatus).toContain('Config güncel');

      // Onay kuyruğundaki 202 yazımı önbelleği sıfırlasa da sonraki yineleme tamamen önbellekten gelir.
      const cacheMid1 = (await hostApi.signingStatus(keys.alice)).cache;
      const phoneStatus2 = await app.refreshConfig();
      const cacheMid2 = (await hostApi.signingStatus(keys.alice)).cache;
      expect(phoneStatus2).toContain('Config güncel');
      expect(cacheMid2.signaturesProduced).toBe(cacheMid1.signaturesProduced);
      expect(cacheMid2.cacheHits).toBeGreaterThan(cacheMid1.cacheHits);
      cacheBefore = cacheMid2;
    });

    await test.step('Web (bob) + Mobil: bob onaylar → önbellek yeni imzayı üretir, telefon v+1 alır ve bağlanır', async () => {
      await alice.openApprovals('pending');
      expect((await alice.approveButtonState(crId)).disabled).toBe(true);

      await bob.openApprovals('pending');
      await bob.expandChange(crId);
      const approveRes = await bob.approveChange(crId);
      expect(approveRes.status, approveRes.body).toBe(200);
      const decided = JSON.parse(approveRes.body);
      expect(decided.status).toBe('applied');
      await bob.snapWithToast(`bob onayladı: #${crId} uygulandı`);

      const cacheAfterApprove = (await hostApi.signingStatus(keys.bob)).cache;
      expect(cacheAfterApprove.signaturesProduced).toBeGreaterThan(cacheBefore.signaturesProduced);

      const phoneStatus = await app.refreshConfig();
      expect(phoneStatus).toContain('Yeni config uygulandı');
      expect(SampleApp.hostVersion(phoneStatus, TARGET_HOST)).toBe(v0 + 1);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      await app.snap(`telefon v${v0 + 1} aldı ve bağlandı`);
    });

    await test.step('Mobil: atestasyon geçer (mock host 200), mTLS geçer, public ve token_mtls vault dosyaları açılır', async () => {
      const attestText = await app.attest();
      expect(attestText).toContain('Atestasyon geçti');
      expect(attestText).toMatch(/PinVault-Token \(\d+ karakter/);
      expect(attestText).toContain('HTTP 200');
      await app.snap('atestasyon geçti ve mock host token kabul etti');

      await app.openMtls();
      expect(await app.expectMtls(true)).toContain('HTTP 200');
      await app.backToMain();

      await app.openVault();
      const flagsStatus = await app.fetchVault(FLAGS_KEY);
      expect(flagsStatus).toContain('indirildi');
      expect(flagsStatus).toContain(publicBody);

      const secretFetch = await app.fetchVault(SECRET_KEY);
      expect(secretFetch).toContain('indirildi');
      expect(secretFetch).toContain('Kilitli');
      const secretUnlock = await app.unlockVault(SECRET_KEY);
      expect(secretUnlock).toContain('açıldı');
      expect(secretUnlock).toContain(secretBody);
      await app.snap('vault public ve token_mtls dosyaları açıldı');
      await app.backToMain();
    });

    await test.step('Web: Bağlı Cihazlar, Bağlantı Geçmişi, Denetim Kaydı ve Vault Dağıtım Geçmişi tutarlı', async () => {
      await bob.openHostIn(env.VAULT_API, TARGET_HOST);
      await bob.expectClientRow(run.model, { version: v0 + 1, status: 'healthy' });
      await bob.expectLatestConnection(run.model, { status: 'healthy' });
      await bob.snapCard('#client-devices-card', `Bağlı Cihazlar: v${v0 + 1} healthy`);

      await bob.openAudit();
      const entries = (await hostApi.auditLog({ limit: 40, key: keys.bob })).entries || [];
      const pinsChanged = entries.find(
        (e) => e.action === 'pins_changed' && e.actor === 'alice (approved by bob)' && (e.target || '').includes(TARGET_HOST),
      );
      const changeApplied = entries.find(
        (e) => e.action === 'change_applied' && e.actor === 'bob' && (e.summary || '').startsWith(`#${crId} `),
      );
      expect(pinsChanged, 'alice (approved by bob) pins_changed kaydı').toBeTruthy();
      expect(changeApplied, 'bob change_applied kaydı').toBeTruthy();
      const verify = await bob.verifyAuditChain();
      expect(verify.status).toBe(200);
      expect(verify.json.ok).toBe(true);
      await bob.snapAudit(`Denetim Kaydı: #${crId} zincir sağlam`, { ids: [pinsChanged.id, changeApplied.id] });

      await bob.expectDistribution(env.VAULT_API, { key: FLAGS_KEY, deviceModel: run.model, status: 'downloaded' });
      await bob.expectDistribution(env.SECURE_VAULT_API, { key: SECRET_KEY, deviceModel: run.model, status: 'downloaded' });
      await bob.snap('Vault dağıtım geçmişi');
    });
  } finally {
    for (const id of createdCrs) {
      try {
        const cr = (await hostApi.changeRequests('pending', keys.bob)).find((c) => c.id === id);
        if (cr) await hostApi.rejectChange(id, 'E2E temizliği', keys.bob);
      } catch {
        /* sunucu durdurulmuş ya da yeniden başlatılıyor olabilir */
      }
    }
    if (alice) await alice.context.close().catch(() => {});
    if (bob) await bob.context.close().catch(() => {});
    if (overridden) await hostControl.resetEnv().catch(() => {});
    await hostApi.deleteVaultFile(env.VAULT_API, FLAGS_KEY).catch(() => {});
    await hostApi.deleteVaultFile(env.SECURE_VAULT_API, SECRET_KEY).catch(() => {});
    if (originalPolicy) await hostApi.api(POLICY_PATH, { method: 'PUT', body: originalPolicy }).catch(() => {});
    await secureVault.cleanup({ device }, sv);
  }
});
