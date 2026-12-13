// S12 — Aynı alanı iki kez taşıyan anahtar seti, ve sürüm sıçraması (güvenlik incelemesi 2026-12-12, F1 ve A3).
//
// Bir anahtar seti, kurtarma anahtarıyla imzalanmış bir JSON metnidir. iPhone'lar
// aynı adı taşıyan iki alandan İLKİNİ okur, Android ve sunucu SONUNCUSUNU. İki "keys"
// alanı olan bir set onay kartında sunucunun imzalayıcılarını gösteriyor, Android'i
// onlarda tutuyor, bütün iPhone'larda ise ilk listedeki anahtarı yürürlüğe sokuyordu.
// Artık her imzalı JSON tek bir kurala uyar (SignedJson): sunucu yüklemeyi, onay kartını
// ve signing-keys.sh sign'ı reddeder.
//
// Ayrıca bir set yürürlüktekinden en fazla 1.000.000 sürüm yukarıda olabilir (sürümler
// geri inmez; tek bir başıboş sürüm telefonları eski sette bırakırdı). İlk set muaf.
//
// Geçici test sunucusunda, telefonsuz koşar; sonunda ortam .env'e döner.
const fs = require('fs');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const lab = require('../lib/signingLab');
const offlineKeys = require('../lib/offlineKeys');

function wire(payloadText, recovery) {
  return { payload: payloadText, signatures: [{ keyId: recovery.keyId, signature: offlineKeys.sign(recovery, payloadText) }] };
}

async function upload(testInfo, title, payloadText, recovery) {
  const r = await fresh.api('/api/v1/signing-keyset', { method: 'PUT', body: wire(payloadText, recovery) });
  await attachText(testInfo, title, [`PUT /api/v1/signing-keyset`, `payload: ${payloadText}`, '', `HTTP ${r.status}`, r.text].join('\n'));
  return r;
}

test('Sunucu+Terminal: aynı alanı iki kez taşıyan anahtar seti yüklenemez ve imzalanamaz; sürüm bir milyondan fazla sıçrayamaz', async ({}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  await fresh.ensure();
  const recovery = lab.ensureKey(lab.KEYS.recovery);
  const recoveryEnv = { RECOVERY_PUBLIC_KEYS: recovery.pub };
  const rogue = lab.ensureKey('lab-s12-rogue');

  try {
    let N;
    let serverKeys;
    let scope;
    await test.step('Sunucu: kurtarma anahtarı açılır; sıradaki sürüm ve sunucunun imzalayıcıları okunur', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: RECOVERY_PUBLIC_KEYS = lab-recovery', recoveryEnv,
        { display: `./scripts/env-override.sh set RECOVERY_PUBLIC_KEYS=$(cat ${lab.REL_KEYS}/${lab.KEYS.recovery}.pub)` });
      N = await lab.nextKeySetVersion();
      serverKeys = (await lab.signingKeyInfo()).signers.map((s) => s.publicKey);
      scope = (await lab.configApiScope()).split(',');
    });

    const keysJson = (keys) => JSON.stringify(keys);
    // Önce sahte anahtar (iPhone bunu okurdu), sonra sunucunun imzalayıcıları (kart ve Android bunu).
    const twice = (version) => `{"type":"pinvault-signing-keys","version":${version},"keys":${keysJson([rogue.pub])},"requiredSignatures":1,` +
      `"keys":${keysJson(serverKeys)},"requiredSignatures":${serverKeys.length},"configApiIds":${keysJson(scope)}}`;
    const clean = (version) => JSON.stringify({ type: 'pinvault-signing-keys', version, keys: serverKeys, configApiIds: scope });

    await test.step('Terminal: iki "keys" alanlı set reddedilir (422, "given twice"); aynı ad kaçışla yazılmış olsa da; hiçbir şey saklanmaz', async () => {
      const r = await upload(testInfo, 'İki "keys" ve iki "requiredSignatures"', twice(N), recovery);
      expect(r.status).toBe(422);
      expect(r.text).toContain('given twice');
      const escaped = twice(N).replace('"keys":' + keysJson(serverKeys), '"k\\u0065ys":' + keysJson(serverKeys));
      const e = await upload(testInfo, 'İkinci "keys" kaçışla yazılmış: "k\\u0065ys"', escaped, recovery);
      expect(e.status).toBe(422);
      expect((await lab.signingStatus()).keySet.version).toBe(N - 1);
    });

    await test.step('Terminal: signing-keys.sh sign böyle bir seti imzalamaz, hangi alanın yinelendiğini söyler', async () => {
      const file = lab.labFile('s12-twice.json');
      fs.writeFileSync(file.abs, JSON.stringify({ payload: twice(N), signatures: [] }));
      let out = '';
      let refused = false;
      try {
        out = lab.run('./scripts/signing-keys.sh', ['sign', file.rel, '-s', lab.KEYS.recovery, '-y']);
      } catch (err) {
        refused = true;
        out = err.output || err.message;
      }
      await attachText(testInfo, 'signing-keys.sh sign (iki "keys" alanlı dosya)', [
        `$ OFFLINE_KEYS_DIR=${lab.REL_KEYS} ./scripts/signing-keys.sh sign ${file.rel} -s ${lab.KEYS.recovery} -y`, '', out,
      ].join('\n'));
      expect(refused).toBe(true);
      expect(out).toContain('birden fazla geçiyor');
      expect(JSON.parse(fs.readFileSync(file.abs, 'utf8')).signatures).toEqual([]);
    });

    await test.step('Terminal: temiz set yüklenir; ardından bir milyondan fazla sıçrayan sürüm reddedilir, bir sonraki sürüm kabul edilir', async () => {
      expect((await upload(testInfo, `Temiz set v${N}`, clean(N), recovery)).status).toBe(200);
      const jump = await upload(testInfo, `Set v${N + 1_000_001} (v${N}'den 1.000.001 yukarıda)`, clean(N + 1_000_001), recovery);
      expect(jump.status).toBe(422);
      expect(jump.text).toContain('more than 1,000,000');
      expect((await upload(testInfo, `Set v${N + 1}`, clean(N + 1), recovery)).status).toBe(200);
      expect((await lab.signingStatus()).keySet.version).toBe(N + 1);
    });
  } finally {
    await lab.resetEnv({ force: true }).catch((e) => console.warn(`[S12] ortam sıfırlanamadı: ${e.message}`));
  }
});
