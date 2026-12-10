// U05 — Yükseltmeden önce ön kontrol (scripts/preflight.sh, sunucu --preflight).
//
// Bu sürüm, imza ve kurtarma anahtarlarını cihazların tek kuralıyla okuyor:
// standart biçimde olmayan bir anahtar (sıkıştırılmış nokta, açık parametreli
// eğri) ya da boş giriş artık anahtar sayılmıyor. Çalışan bir kurulumda bu ancak
// iki yerde iz bırakır: ayardaki bir anahtar (sunucu açılmaz) ve daha önce
// yayınlanmış bir anahtar seti (güncellenen uygulamalar seti ve onu taşıyan her
// config'i reddeder). Operatör bunu yükseltmeden ÖNCE görmeli:
//   - preflight.sh yeni imajı derler, açılışı verinin KOPYASI üzerinde koşturur;
//     çalışan container'a ve verinin kendisine dokunmaz;
//   - ayardaki standart dışı anahtar FAIL'dir ve mesaj aynı anahtarın standart
//     biçimini yazar; signing-keys.sh normalize de aynı sonucu verir;
//   - yayınlanmış sette boş giriş: panelin kurulum ekranında "Yayınlanmış anahtar
//     seti" HAZIR DEĞİL, durum ucunda sorun, açılış günlüğünde ERROR, ön kontrolde
//     FAIL; sıradaki sürüm yayınlanınca hepsi kalkar;
//   - sette RSA anahtar: yalnız UYARI (bu sürümün uygulamaları atlar, 2.16.0 ve
//     öncesi reddedebilir), ön kontrol yine hazır.
// Bozuk setler sunucunun yükleme kapısından geçmez (yükleme reddeder); daha eski
// bir sunucunun yayınlamış olabileceği seti canlandırmak için container
// durdurulup satır veritabanına doğrudan yazılır.
//
// Geçici test sunucusunda, telefonsuz koşar; sonunda ortam .env'e döner ve
// yürürlükteki set yine signing-keys.sh ile yapılmış düzgün bir settir.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync, execFileSync } = require('child_process');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const lab = require('../lib/signingLab');
const offlineKeys = require('../lib/offlineKeys');

const DB = () => path.join(fresh.DIR, 'data/db/pinvault.db');

/** preflight.sh'ı geçici sunucunun dizininde koşturur; çıkış kodunu ve çıktıyı döndürür (hata fırlatmaz). */
function preflight(extraEnv = {}) {
  const res = spawnSync('sh', ['-c', 'exec ./scripts/preflight.sh 2>&1'], {
    cwd: fresh.DIR,
    encoding: 'utf8',
    timeout: 20 * 60 * 1000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, ...extraEnv },
  });
  return { status: res.status, out: `${res.stdout || ''}${res.error ? res.error.message : ''}` };
}

/** Çıktının özet kısmı (uzun derleme ve açılış satırları olmadan). */
function summary(out) {
  const at = out.lastIndexOf('PinVault preflight summary');
  return at < 0 ? out.slice(-4000) : out.slice(at);
}

async function runPreflight(testInfo, title, extraEnv = {}, display = './scripts/preflight.sh') {
  const r = preflight(extraEnv);
  await attachText(testInfo, title, [`(cwd: .local/host-fresh)`, `$ ${display}`, '…', summary(r.out).trimEnd(), `[exit ${r.status}]`].join('\n'));
  return r;
}

function containerState() {
  return execFileSync('docker', ['inspect', '-f', '{{.Id}} {{.State.StartedAt}} {{.State.Status}}', fresh.CONTAINER], { encoding: 'utf8' }).trim();
}

/** data/ altında anahtar ve sertifika dosyalarının SHA-256'ları (veritabanı canlı sunucu yazdığı için dışarıda). */
function keyMaterial() {
  const out = {};
  const walk = (dir) => {
    if (!fs.existsSync(dir)) return;
    for (const name of fs.readdirSync(dir)) {
      const file = path.join(dir, name);
      const st = fs.statSync(file);
      if (st.isDirectory()) walk(file);
      else out[path.relative(fresh.DIR, file)] = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('base64');
    }
  };
  walk(path.join(fresh.DIR, 'data/certs'));
  for (const name of fs.readdirSync(path.join(fresh.DIR, 'data'))) {
    if (/^signing-key.*\.pem$/.test(name)) out[`data/${name}`] = crypto.createHash('sha256').update(fs.readFileSync(path.join(fresh.DIR, 'data', name))).digest('base64');
  }
  return out;
}

/** Aynı anahtarın sıkıştırılmış nokta ile yazılışı (openssl ec -conv_form compressed). */
function compressedForm(pubB64) {
  return execFileSync('openssl', ['ec', '-pubin', '-inform', 'DER', '-conv_form', 'compressed', '-outform', 'DER'], {
    input: Buffer.from(pubB64, 'base64'),
    stdio: ['pipe', 'pipe', 'ignore'],
  }).toString('base64');
}

/**
 * Daha eski bir sunucunun yayınlamış olabileceği seti canlandırır: container durur,
 * satır veritabanına yazılır, container yeniden açılır. Açılış günlüğünü döndürür.
 */
async function injectSet(testInfo, title, version, keys, recovery) {
  const payload = JSON.stringify({ type: 'pinvault-signing-keys', version, keys, requiredSignatures: 1 });
  const signatures = JSON.stringify([{ keyId: recovery.keyId, signature: offlineKeys.sign(recovery, payload) }]);
  const q = (s) => `'${s.replace(/'/g, "''")}'`;
  const sql = `INSERT INTO signing_key_sets (version, payload, signatures, uploaded_by, uploaded_at) VALUES (${version}, ${q(payload)}, ${q(signatures)}, 'eski-sunucu', '2026-11-01T00:00:00Z');`;
  const since = new Date().toISOString();
  fresh.compose(['stop', 'pinvault-host']);
  execFileSync('sqlite3', [DB(), sql], { encoding: 'utf8' });
  fresh.compose(['start', 'pinvault-host']);
  await fresh.waitHealthy();
  await lab.waitConfigApi();
  const logs = fresh.compose(['logs', '--no-color', '--since', since, 'pinvault-host']);
  const lines = logs.split('\n').filter((l) => /signing-key set/.test(l));
  await attachText(
    testInfo,
    title,
    [
      '$ docker compose stop pinvault-host',
      `$ sqlite3 data/db/pinvault.db "INSERT INTO signing_key_sets … v${version}"`,
      `payload: ${payload}`,
      '$ docker compose start pinvault-host',
      '',
      'Açılış günlüğü (anahtar seti satırları):',
      ...(lines.length ? lines : ['(yok)']),
    ].join('\n'),
  );
  return lines.join('\n');
}

test('Sunucu+Web+Terminal: yükseltmeden önce ön kontrol — verinin kopyasında açılış; standart dışı anahtar ve yayınlanmış bozuk set FAIL, RSA anahtar yalnız UYARI; panel ve durum ucu aynı şeyi söylüyor', async ({
  browser,
}, testInfo) => {
  test.setTimeout(45 * 60 * 1000);
  await fresh.ensure();
  const recovery = lab.ensureKey(lab.KEYS.recovery);
  const recoveryEnv = { RECOVERY_PUBLIC_KEYS: recovery.pub };
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const page = dashboard.page;
  const check = (id) => page.locator(`tr[data-setup-check="${id}"]`).first();
  const openSetup = async () => {
    await page.click('#nav-setup');
    await expect(page.locator('#setup-view')).toBeVisible({ timeout: 30_000 });
    await page.click('[data-action="renderSetupSection"]');
    await page.waitForTimeout(1000);
  };

  try {
    await test.step('Terminal: temiz kurulumda ön kontrol "hazır" der; çalışan container ve anahtar/sertifika dosyaları olduğu gibi kalır', async () => {
      const container = containerState();
      const before = keyMaterial();
      const r = await runPreflight(testInfo, 'preflight.sh (temiz kurulum)');
      expect(r.status, summary(r.out)).toBe(0);
      expect(r.out).toContain('Result: ready');
      expect(r.out).toContain('The start-up checks pass');
      expect(containerState()).toBe(container);
      expect(await fresh.isHealthy()).toBe(true);
      expect(keyMaterial()).toEqual(before);
      // Copies live in one private directory per user (pinvault-preflight-<user>, 0700); none stays.
      const work = path.join(fresh.DIR, 'data/.preflight');
      const runs = fs.existsSync(work)
        ? fs.readdirSync(work).flatMap((d) => (fs.statSync(path.join(work, d)).isDirectory() ? fs.readdirSync(path.join(work, d)) : [d]))
        : [];
      expect(runs).toEqual([]);
    });

    await test.step('Terminal: yarıda kesilmiş bir kontrolün bıraktığı kopya (2 saatlik) bir sonraki kontrolde silinir', async () => {
      const dir = '/data/.preflight/pinvault-preflight-pinvault';
      const leftover = `${dir}/run-kesildi`;
      fresh.compose(['exec', '-T', '-u', '10001:10001', 'pinvault-host', 'sh', '-c',
        `mkdir -p ${leftover}/keys && chmod 700 /data/.preflight ${dir} ${leftover} && echo kopya > ${leftover}/keys/signing-key.pem && touch -d '2 hours ago' ${leftover}`]);
      const r = await runPreflight(testInfo, 'preflight.sh — eski bir kopya duruyor');
      expect(r.status, summary(r.out)).toBe(0);
      expect(summary(r.out)).toContain('WARN Removed the copy an interrupted check left behind');
      expect(fs.existsSync(path.join(fresh.DIR, 'data/.preflight/pinvault-preflight-pinvault/run-kesildi'))).toBe(false);
    });

    const compressed = compressedForm(recovery.pub);
    await test.step('Terminal: signing-keys.sh normalize — sıkıştırılmış noktalı yazılış aynı anahtarın standart biçimine döner', async () => {
      const out = await lab.op(testInfo, 'signing-keys.sh normalize <sıkıştırılmış nokta>', {
        display: `./scripts/signing-keys.sh normalize ${compressed}`,
        file: './scripts/signing-keys.sh',
        args: ['normalize', compressed],
        note: `beklenen (lab-recovery.pub): ${recovery.pub}`,
      });
      expect(compressed).not.toBe(recovery.pub);
      expect(out.trim().split('\n').pop()).toBe(recovery.pub);
    });

    await test.step('Terminal: RECOVERY_PUBLIC_KEYS sıkıştırılmış noktayla yazılmış → ön kontrol FAIL, mesaj standart biçimi yazar; çalışan sunucu etkilenmez', async () => {
      const container = containerState();
      const r = await runPreflight(testInfo, 'preflight.sh — RECOVERY_PUBLIC_KEYS standart dışı', { RECOVERY_PUBLIC_KEYS: compressed },
        `RECOVERY_PUBLIC_KEYS=${compressed.slice(0, 24)}… ./scripts/preflight.sh`);
      expect(r.status).toBe(1);
      const s = summary(r.out);
      expect(s).toContain('FAIL The server would not start');
      expect(s).toContain(recovery.pub);
      expect(s).toContain('Result: NOT ready');
      expect(containerState()).toBe(container);
    });

    let N;
    let serverKeys;
    await test.step('Sunucu: kurtarma anahtarı açılır; eski bir sunucunun yayınlamış olabileceği set canlandırılır — vN = {sunucu anahtarı, ""}', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: RECOVERY_PUBLIC_KEYS = lab-recovery', recoveryEnv, {
        display: `./scripts/env-override.sh set RECOVERY_PUBLIC_KEYS=$(cat ${lab.REL_KEYS}/${lab.KEYS.recovery}.pub)`,
      });
      N = await lab.nextKeySetVersion();
      serverKeys = (await lab.signingKeyInfo()).signers.map((s) => s.publicKey);
      const log = await injectSet(testInfo, `Set v${N} veritabanına yazılır (boş girişli)`, N, [...serverKeys, ''], recovery);
      expect(log).toContain(`v${N}`);
      expect(log).toMatch(/is empty/);
    });

    await test.step('Web+Terminal: panel "Yayınlanmış anahtar seti" HAZIR DEĞİL; durum ucu sorunu adlandırıyor', async () => {
      await openSetup();
      const row = check('published_key_set');
      await expect(row).toBeVisible({ timeout: 30_000 });
      await expect(row).toHaveAttribute('data-setup-level', 'fail');
      await expect(row).toContainText('is empty');
      await expect(row).toContainText(`keyset -v ${N + 1}`);
      // "Nasıl yapılır": hazır olmayan her satırda olduğu gibi (K10).
      await row.locator('[data-action="toggleSetupHowto"]').click();
      await expect(page.locator('tr.setup-howto[data-setup-howto="server:published_key_set"]')).toContainText('signing-keys.sh upload');
      await dashboard.snapCard(`tr[data-setup-check="published_key_set"]`, 'Kurulum Sihirbazı: yayınlanmış set telefonların reddedeceği bir giriş taşıyor');
      const status = await lab.signingStatus();
      await attachText(testInfo, 'GET /api/v1/signing/status → problems', JSON.stringify(status.keySet.problems, null, 2));
      expect(status.keySet.problems.map((p) => p.kind)).toEqual(['refused_entry']);
      expect(status.keySet.problems[0].entry).toBe(serverKeys.length);
    });

    await test.step('Terminal: ön kontrol FAIL — güncellenen uygulamalar seti reddeder; sıradaki sürüm istenir', async () => {
      const r = await runPreflight(testInfo, `preflight.sh — yayınlanmış set v${N} boş girişli`, recoveryEnv,
        `RECOVERY_PUBLIC_KEYS=$(cat …/lab-recovery.pub) ./scripts/preflight.sh`);
      expect(r.status).toBe(1);
      const s = summary(r.out);
      expect(s).toMatch(/FAIL The published signing-key set v\d+, key \d+ of \d+, is empty/);
      expect(s).toContain(`publish version ${N + 1}`);
    });

    await test.step('Terminal+Web: sıradaki sürüm signing-keys.sh ile yayınlanır → panel satırı kalkar, ön kontrol hazır', async () => {
      const file = lab.labFile(`u05-keyset-v${N + 1}.json`);
      const scope = await lab.configApiScope();
      await lab.op(testInfo, `signing-keys.sh keyset: v${N + 1}`, {
        display: `./scripts/signing-keys.sh keyset -v ${N + 1} -k server -s ${lab.KEYS.recovery} -a ${scope} -o ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['keyset', '-v', String(N + 1), '-k', 'server', '-s', lab.KEYS.recovery, '-a', scope, '-o', file.rel],
      });
      const up = await lab.op(testInfo, `signing-keys.sh upload: v${N + 1}`, {
        display: `./scripts/signing-keys.sh upload ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['upload', file.rel],
      });
      expect(up).toContain('HTTP 200');
      await openSetup();
      await expect(check('published_key_set')).toHaveCount(0);
      expect((await lab.signingStatus()).keySet.problems).toEqual([]);
      const r = await runPreflight(testInfo, `preflight.sh — set v${N + 1} yayınlandıktan sonra`, recoveryEnv,
        `RECOVERY_PUBLIC_KEYS=$(cat …/lab-recovery.pub) ./scripts/preflight.sh`);
      expect(r.status, summary(r.out)).toBe(0);
      expect(summary(r.out)).toContain('Devices on this release accept the published signing-key set');
    });

    await test.step('Sunucu+Web+Terminal: sette RSA anahtar → yalnız UYARI (bu sürümün uygulamaları atlar); ön kontrol hazır; düzgün setle kapanır', async () => {
      const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const v = N + 2;
      await injectSet(testInfo, `Set v${v} veritabanına yazılır (RSA anahtarlı)`, v, [...serverKeys, rsa], recovery);
      await openSetup();
      const row = check('published_key_set');
      await expect(row).toHaveAttribute('data-setup-level', 'warn', { timeout: 30_000 });
      await expect(row).toContainText('2.16.0 or older');
      await dashboard.snapCard(`tr[data-setup-check="published_key_set"]`, 'Kurulum Sihirbazı: RSA anahtar yalnız eski uygulamalar için uyarı');
      const r = await runPreflight(testInfo, `preflight.sh — yayınlanmış set v${v} RSA anahtarlı`, recoveryEnv,
        `RECOVERY_PUBLIC_KEYS=$(cat …/lab-recovery.pub) ./scripts/preflight.sh`);
      expect(r.status, summary(r.out)).toBe(0);
      expect(summary(r.out)).toMatch(/WARN The published signing-key set v\d+, key \d+ of \d+, is of a kind/);
      const file = lab.labFile(`u05-keyset-v${v + 1}.json`);
      const scope = await lab.configApiScope();
      lab.run('./scripts/signing-keys.sh', ['keyset', '-v', String(v + 1), '-k', 'server', '-s', lab.KEYS.recovery, '-a', scope, '-o', file.rel]);
      expect(lab.run('./scripts/signing-keys.sh', ['upload', file.rel])).toContain('HTTP 200');
      expect((await lab.signingStatus()).keySet.problems).toEqual([]);
    });
  } finally {
    await lab.resetEnv().catch((e) => console.warn(`[U05] ortam sıfırlanamadı: ${e.message}`));
    await page.close().catch(() => {});
  }
});
