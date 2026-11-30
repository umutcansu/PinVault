// X04 — Onay kapısı (PIN_CHANGE_APPROVALS=2) ve kayıt politikası etkileşimi.
//
// İki kişi onayı açıkken kayıt politikası oluşturmak da onaya tabidir
// (`requesterRun`: tek seferlik kod yalnızca isteyene döner):
//   1. alice kayıt politikası oluşturma ister → 202 bekliyor (politika henüz yok),
//   2. alice kendi isteğini onaylayamıyor; bob onaylayınca istek alice için açılır,
//   3. alice aynı isteği yeniden gönderir → politika oluşur ve kod üretilir,
//   4. Telefon kodla başvurur → "Onay bekleniyor"; kodu oluşturan alice (409
//      own_enrollment_code) ya da paylaşılan API_KEY (409) cihazı onaylayamaz,
//   5. bob cihazı onaylar → telefon kaydı tamamlayıp mTLS ile bağlanır.
//
// Ana host üzerinde koşar; ortam finally'de fixture'dan ÖNCE sıfırlanır.
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { Dashboard } = require('../lib/dashboard');
const hostApi = require('../lib/hostApi');
const hostControl = require('../lib/hostControl');
const { keys, adminKeysEnv } = require('../lib/admins');
const env = require('../lib/env');

async function policyNamed(name, key) {
  return ((await hostApi.api('/api/v1/enrollment-policies', { key })).json || []).find((p) => p.name === name);
}

async function requestOf(clientId, key) {
  return ((await hostApi.api('/api/v1/enrollment-requests', { key })).json || []).find((r) => r.clientId === clientId);
}

async function fillPolicyForm(dash, { name, maxDevices = 3, validDays = 1, requireApproval = true }) {
  await dash.openConfigApiTab(env.MTLS_API, 'mtls');
  await dash.page.locator('#enrollment-policies-card').scrollIntoViewIfNeeded();
  await dash.page.fill('#policy-name', name);
  await dash.page.fill('#policy-max', String(maxDevices));
  await dash.page.fill('#policy-days', String(validDays));
  const approval = dash.page.locator('#policy-approval');
  if ((await approval.isChecked()) !== requireApproval) await approval.click();
}

test('X04 — İki kişi onayı + kayıt politikası: politika oluşturma (202 → bob onayı → alice claim) ve cihaz kabulü ayrı yönetici ister', async ({
  app,
  browser,
}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  const name = `x04-saha-${Date.now() % 1_000_000}`;
  const createdCrs = [];
  let overridden = false;
  let alice = null;
  let bob = null;
  let crId;
  let code;
  let clientId;

  try {
    await test.step('Sunucu: ADMIN_KEYS (alice, bob) + PIN_CHANGE_APPROVALS=2; Web: alice ve bob oturumları açılır', async () => {
      await hostControl.setEnv({ ADMIN_KEYS: adminKeysEnv(), PIN_CHANGE_APPROVALS: '2' });
      overridden = true;

      const leftovers = await hostApi.changeRequests('pending', keys.bob);
      for (const cr of leftovers) {
        await hostApi.rejectChange(cr.id, 'E2E temizliği: önceki koşudan kalan istek', keys.bob);
      }

      alice = await Dashboard.openAs(browser, testInfo, keys.alice);
      bob = await Dashboard.openAs(browser, testInfo, keys.bob);
      expect(await alice.adminName()).toBe('alice');
      expect(await bob.adminName()).toBe('bob');
      expect(await alice.adminBadges()).toContain('2 kişi onayı');
    });

    await test.step('Web (alice): kayıt politikası oluşturma isteği → 202 bekliyor, politika henüz oluşmadı', async () => {
      await fillPolicyForm(alice, { name, maxDevices: 3, validDays: 1, requireApproval: true });
      const response = alice.page.waitForResponse(
        (r) => r.url().includes('/api/v1/enrollment-policies') && r.request().method() === 'POST',
        { timeout: 30_000 },
      );
      await alice.page.locator('form[data-action-submit="createEnrollmentPolicy"] button[type="submit"]').click();
      const res = await response;
      expect(res.status()).toBe(202);
      const body = JSON.parse(await res.text());
      expect(body.pendingApproval).toBe(true);
      expect(body.runAfterApproval).toBe(true);
      crId = body.changeRequestId;
      createdCrs.push(crId);
      await alice.snapWithToast(`alice: politika #${crId} onay bekliyor`);
      expect(await policyNamed(name, keys.alice)).toBeUndefined();
    });

    await test.step('Web (bob → alice): bob onaylar (requesterRun), alice aynı isteği çalıştırıp tek seferlik kodu alır', async () => {
      await alice.openApprovals('pending');
      expect((await alice.approveButtonState(crId)).disabled).toBe(true);

      await bob.openApprovals('pending');
      await bob.expandChange(crId);
      const approveRes = await bob.approveChange(crId);
      expect(approveRes.status, approveRes.body).toBe(200);
      const decided = JSON.parse(approveRes.body);
      expect(decided.status).toBe('approved');
      await bob.snap(`bob: politika isteği #${crId} onaylandı (alice çalıştırabilir)`);

      await fillPolicyForm(alice, { name, maxDevices: 3, validDays: 1, requireApproval: true });
      const claimRes = alice.page.waitForResponse(
        (r) => r.url().includes('/api/v1/enrollment-policies') && r.request().method() === 'POST',
        { timeout: 30_000 },
      );
      await alice.page.locator('form[data-action-submit="createEnrollmentPolicy"] button[type="submit"]').click();
      const res = await claimRes;
      expect(res.status()).toBe(200);

      const codeBox = alice.page.locator('#policy-code-value');
      await expect(codeBox).toBeVisible({ timeout: 20_000 });
      code = (await codeBox.textContent()).trim();
      expect(code).toMatch(/^[0-9A-Z]{5}(-[0-9A-Z]{5}){4}$/);

      const policy = await policyNamed(name, keys.alice);
      expect(policy).toBeTruthy();
      expect(policy.createdBy).toBe('alice');
      expect(policy.requireApproval).toBe(true);
      await alice.snapElement(`alice: politika ${name} etkin ve kod gösteriliyor`, '#enrollment-policies-card');
    });

    await test.step('Mobil: telefon kayıt kodunu gönderir → "Onay bekleniyor"', async () => {
      await app.openMtls();
      const pendingStatus = await app.enrollAwaitingApproval(code);
      await app.snap('kayıt koduyla başvuru: Onay bekleniyor');
      expect(pendingStatus).toContain('Onay bekleniyor');
      clientId = /kimlik: (\S+)/.exec(pendingStatus)[1];
      expect(clientId.startsWith(`${name}-`)).toBe(true);
    });

    await test.step('Web: kodu oluşturan alice ve paylaşılan API_KEY cihazı onaylayamaz (409); bob onaylar', async () => {
      let req = await requestOf(clientId, keys.bob);
      if (req && req.heldBy) {
        await hostApi.revokeClientCertIfActive(req.heldBy);
        req = await requestOf(clientId, keys.bob);
      }
      expect(req && req.status).toBe('pending');

      const ownApprove = await hostApi.api(`/api/v1/enrollment-requests/${req.id}/approve`, {
        method: 'POST',
        key: keys.alice,
      });
      const sharedApprove = await hostApi.api(`/api/v1/enrollment-requests/${req.id}/approve`, {
        method: 'POST',
      });
      await attachText(
        testInfo,
        'İki kişi kuralı: kodu oluşturan ve paylaşılan anahtar cihazı onaylayamıyor',
        [
          `alice (createdBy=${name}): HTTP ${ownApprove.status} ${ownApprove.text}`,
          `shared API_KEY: HTTP ${sharedApprove.status} ${sharedApprove.text}`,
        ].join('\n'),
      );
      expect(ownApprove.status).toBe(409);
      expect(ownApprove.json.error).toBe('own_enrollment_code');
      expect(sharedApprove.status).toBe(409);
      expect(sharedApprove.json.error).toBe('named_admin_required');

      await bob.openConfigApiTab(env.MTLS_API, 'mtls');
      await bob.approveEnrollmentRequest(clientId);
      await bob.snap(`bob: cihaz ${clientId} onaylandı`);
    });

    await test.step('Mobil: kayıt tamamlanır ve mTLS bağlantısı geçer', async () => {
      const result = await app.awaitEnrollResult();
      expect(result).toContain(`Kayıt başarılı — CN=PinVault Client: ${clientId}`);
      const mtlsStatus = await app.expectMtls(true);
      expect(mtlsStatus).toContain('HTTP 200');
      await app.snap(`kayıt tamamlandı ve mTLS başarılı: ${clientId}`);
    });
  } finally {
    for (const id of createdCrs) {
      try {
        const cr = (await hostApi.changeRequests('pending', keys.bob)).find((c) => c.id === id);
        if (cr) await hostApi.rejectChange(id, 'E2E temizliği', keys.bob);
      } catch {
        /* yoksay */
      }
    }
    const policy = await policyNamed(name, keys.bob).catch(() => null);
    if (policy && !policy.stoppedAt) {
      await hostApi.api(`/api/v1/enrollment-policies/${policy.id}/stop`, { method: 'POST', key: keys.bob }).catch(() => {});
    }
    if (clientId) await hostApi.retireClientIdentity(clientId).catch(() => {});
    if (alice) await alice.context.close().catch(() => {});
    if (bob) await bob.context.close().catch(() => {});
    if (overridden) await hostControl.resetEnv().catch(() => {});
  }
});
