// Kurulum yolculuğu: vault dosyasını panelde düzenleme ve alias.
//
// Bir yöneticinin gözünden (kara kutu):
//  - dosyanın içeriği panelde ancak "düzenlenebilir" işaretlenince açılır;
//  - Kaydet aynı dosyaya yeni sürüm yazar, cihaz yenisini alır;
//  - biri araya girip kaydettiyse Kaydet üzerine yazmaz;
//  - Farklı kaydet yeni adla ayrı dosya yapar, eskisi olduğu gibi kalır;
//  - eski bir sürüme dönülür: içerik yeni sürüm olarak yazılır, numara geri gitmez;
//  - alias hep aynı adla çekilir, arkadaki dosya panelden değiştirilir ve
//    alias'ın sürümü hiç geri gitmez;
//  - dosya silinince ona bağlı alias da silinir; aynı adla sonradan yüklenen
//    başka bir dosya alias'ı canlandırmaz.
// Cihaz tarafı, Config API'nin cihaz ucuna yapılan isteklerle gösterilir.
// Geçici test sunucusunda çalışır (ana host'un vault dosyalarına dokunulmaz).
const crypto = require('crypto');
const https = require('https');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');

const API = 'default-tls';
const FILE = 'k13-ayar';
const COPY = 'k13-ayar-2';
const COPY2 = 'k13-ayar-3';
const JSONF = 'k13-ayar.json';
const UPJSON = 'k13-yukleme.json';
const UPXML = 'k13-yukleme.xml';
const UPINI = 'k13-yukleme-ini';
const ALIAS = 'k13-guncel';
const LABEL = 'Mağaza ayarı';

/**
 * Cihazın yaptığı istek: Config API'nin dosya ucu. Sunucunun sertifikası kendi
 * imzaladığı bir sertifika olduğundan zincir yerine, cihazın yaptığı gibi,
 * sunucunun pin'i doğrulanır (SPKI SHA-256, demo-server.pins).
 */
function deviceFetch(name, version = 0) {
  const pins = fresh.hostPins();
  return new Promise((resolve, reject) => {
    const req = https.request(
      { host: '127.0.0.1', port: fresh.PORTS.https, path: `/api/v1/vault/${name}?version=${version}`, method: 'GET', rejectUnauthorized: false },
      (res) => {
        const spki = res.socket.getPeerCertificate().pubkey;
        const pin = crypto.createHash('sha256').update(spki).digest('base64');
        if (!pins.some((p) => p.includes(pin))) {
          res.destroy();
          return reject(new Error(`Sunucu sertifikası pin'lerle eşleşmiyor: ${pin}`));
        }
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            text: Buffer.concat(chunks).toString('utf8'),
            version: Number(res.headers['x-vault-version'] || 0),
            signed: !!res.headers['x-vault-signature'],
          }),
        );
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('Kurulum: vault metin dosyası panelde düzenlenir, farklı kaydedilir ve alias ile verilir', async ({ browser }, testInfo) => {
  test.setTimeout(10 * 60 * 1000);
  await fresh.ensure();

  const dashboard = await fresh.openDashboard(browser, testInfo);
  const page = dashboard.page;
  const vaultApi = `/api/v1/config-apis/${API}/vault`;
  const aliasApi = `/api/v1/config-apis/${API}/vault-aliases`;
  const openDetail = async (name) => {
    await dashboard.openConfigApiTab(API, 'vault');
    await dashboard.vaultFileRow(name).click();
    await expect(page.locator('.section-title-main')).toContainText(name);
  };
  const openEditor = async (name) => {
    await openDetail(name);
    await page.locator('#vault-edit-open').click();
    await expect(page.locator('#vault-edit-text .CodeMirror')).toBeVisible();
  };
  // Düzenleyici (CodeMirror): metni okur; yazarken kullanıcı gibi tıklar, hepsini seçer, yazar.
  const cmText = (host) => page.evaluate((sel) => document.querySelector(`${sel} .CodeMirror`).CodeMirror.getValue(), host);
  const editorText = () => cmText('#vault-edit-text');
  const typeInEditor = async (text) => {
    await page.locator('#vault-edit-text .CodeMirror').click();
    await page.keyboard.press('ControlOrMeta+A');
    await page.keyboard.insertText(text);
    await expect.poll(editorText).toBe(text);
  };

  // Silinip yeniden yüklenen dosya ve alias sürümünü kaldığı yerden sürdürür:
  // tekrar koşularda sayılar 1'den başlamaz, bu yüzden hepsi ilk okunan sürüme göredir.
  let v0 = 0; // dosyanın yüklendiği sürüm
  let c0 = 0; // farklı kaydedilen dosyanın ilk sürümü
  let a0 = 0; // alias'ın ilk sürümü
  try {
    await test.step('Web: yüklenen dosyanın içeriği panelde kapalıdır; düzenleme izni ve görünen ad verilir', async () => {
      v0 = await dashboard.uploadVaultText(API, FILE, 'renk=mavi\nsure=30', { policy: 'public', encryption: 'plain' });
      await openDetail(FILE);
      await expect(page.locator('#vault-edit-open')).toHaveCount(0);
      const closed = await fresh.api(`${vaultApi}/${FILE}/content`);
      expect(closed.status).toBe(403);
      expect(closed.text).not.toContain('renk=mavi');
      await dashboard.snap('dosya detayı: içerik panelde kapalı');

      await page.fill('#vault-info-label', LABEL);
      await page.fill('#vault-info-description', 'Mağaza uygulamasının okuduğu ayarlar');
      await page.check('#vault-info-editable');
      await page.locator('#vault-info-save').click();
      await expect(page.locator('#vault-edit-open')).toBeVisible();
      await expect(page.locator('.section-title-main')).toContainText(LABEL);

      await dashboard.openConfigApiTab(API, 'vault');
      await expect(dashboard.vaultFileRow(FILE)).toContainText(LABEL);
      expect(await dashboard.vaultVersion(FILE)).toBe(v0); // ad ve izin sürümü değiştirmez
      await dashboard.snap('dosya listesi: görünen ad ve düzenlenebilir işareti');
    });

    await test.step('Web + cihaz: Kaydet aynı dosyaya yeni sürüm yazar, cihaz yenisini alır', async () => {
      await openEditor(FILE);
      await expect.poll(editorText).toBe('renk=mavi\nsure=30');
      await typeInEditor('renk=yeşil\nsure=30');
      await dashboard.snap('düzenleyici: metin değiştirildi');
      await page.locator('#vault-edit-save').click();
      await expect(page.locator('#vault-edit-open')).toBeVisible(); // detay yeniden çizildi

      const got = await deviceFetch(FILE, v0);
      await attachText(testInfo, 'Cihazın çektiği dosya (Kaydet sonrası)', `HTTP ${got.status} · v${got.version} · imzalı=${got.signed}\n${got.text}`);
      expect(got.status).toBe(200);
      expect(got.version).toBe(v0 + 1);
      expect(got.text).toBe('renk=yeşil\nsure=30');
      expect(got.signed).toBe(true);

      const audit = await fresh.api('/api/v1/audit-log?limit=200');
      expect(audit.text).toContain('vault_file_viewed');
    });

    await test.step('Web: düzenlerken başkası kaydettiyse Kaydet üzerine yazmaz', async () => {
      await openEditor(FILE); // v0+1 düzenleniyor
      await typeInEditor('renk=kırmızı');
      // Bu sırada başka bir yönetici yeni içerik yükler (v0+2).
      const other = await fetch(`${fresh.WEB_URL}${vaultApi}/${FILE}`, {
        method: 'PUT',
        headers: { 'X-API-Key': fresh.apiKey(), 'Content-Type': 'application/octet-stream', 'X-PinVault-Admin': '1' },
        body: 'renk=mor',
      });
      expect(other.status).toBe(200);
      await page.locator('#vault-edit-save').click();
      // Önceki adımların bildirimleri hâlâ ekranda olabilir: çakışma bildirimi beklenir.
      const conflict = page.locator('.toast', { hasText: 'Kaydedilmedi' }).last();
      await expect(conflict).toBeVisible();
      await attachText(testInfo, 'Çakışma uyarısı', (await conflict.innerText()).trim());
      await expect.poll(editorText).toBe('renk=kırmızı'); // yazdığı metin kaybolmadı
      await dashboard.snap('çakışma: kaydedilmedi, metin yerinde');
      const now = await deviceFetch(FILE);
      expect(now.version).toBe(v0 + 2);
      expect(now.text).toBe('renk=mor');
    });

    await test.step('Web + cihaz: Kayıtlı Sürümler — eski sürüm görüntülenir ve o sürüme dönülür', async () => {
      await openDetail(FILE);
      const card = page.locator('#vault-stored-versions');
      await expect(card.locator(`tr[data-stored-version="${v0 + 2}"]`)).toContainText('şu anki');
      await expect(card.locator(`tr[data-stored-version="${v0}"]`)).toBeVisible();
      await dashboard.snap('kayıtlı sürümler');

      // İlk sürümün metni görüntülenir.
      await card.locator(`[data-action="viewVaultVersion"][data-arg2="${v0}"]`).click();
      await expect(page.locator('#vault-version-text .CodeMirror')).toBeVisible();
      await expect.poll(() => cmText('#vault-version-text')).toBe('renk=mavi\nsure=30');
      await dashboard.snap('eski sürümün içeriği');
      await page.locator('#pv-result-dialog-close').click();

      // İlk sürüme dönülür: içerik yeni sürüm (v0+3) olarak yazılır.
      await card.locator(`[data-action="restoreVaultVersion"][data-arg2="${v0}"]`).click();
      await expect(page.locator(`#vault-stored-versions tr[data-stored-version="${v0 + 3}"]`)).toContainText('şu anki');
      await expect(page.locator(`#vault-stored-versions tr[data-stored-version="${v0 + 3}"]`)).toContainText(`v${v0} geri getirildi`);
      const back = await deviceFetch(FILE, v0 + 2);
      await attachText(testInfo, 'Geri dönüş sonrası cihazın çektiği', `HTTP ${back.status} · v${back.version}\n${back.text}`);
      expect(back.status).toBe(200);
      expect(back.version).toBe(v0 + 3);
      expect(back.text).toBe('renk=mavi\nsure=30');
      await dashboard.snap('ilk sürüme dönüldü: yeni sürüm olarak');

      // Senaryonun devamı için "renk=mor" içeriğine geri dönülür (v0+4).
      await page.locator(`#vault-stored-versions [data-action="restoreVaultVersion"][data-arg2="${v0 + 2}"]`).click();
      await expect(page.locator(`#vault-stored-versions tr[data-stored-version="${v0 + 4}"]`)).toContainText('şu anki');
      v0 += 2; // bundan sonra dosya v0+2'de ve içeriği "renk=mor"
      const audit = await fresh.api('/api/v1/audit-log?limit=200');
      expect(audit.text).toContain('vault_file_restored');
    });

    await test.step('Web: Farklı kaydet yeni adla ayrı dosya yapar, eskisi olduğu gibi kalır', async () => {
      await openEditor(FILE);
      await typeInEditor('renk=turuncu');
      // Var olan bir ada farklı kaydedilemez.
      await page.fill('#vault-edit-saveas-key', FILE);
      await page.locator('#vault-edit-saveas').click();
      await expect(page.locator('#vault-edit-text')).toBeVisible();
      await page.fill('#vault-edit-saveas-key', COPY);
      await page.locator('#vault-edit-saveas').click();
      await expect(page.locator('.section-title-main')).toContainText(COPY);

      const original = await deviceFetch(FILE);
      const copy = await deviceFetch(COPY);
      await attachText(testInfo, 'Farklı kaydet sonrası', `${FILE}: v${original.version} "${original.text}"\n${COPY}: v${copy.version} "${copy.text}"`);
      expect(original.text).toBe('renk=mor');
      expect(original.version).toBe(v0 + 2);
      expect(copy.text).toBe('renk=turuncu');
      c0 = copy.version;
      await dashboard.snap('farklı kaydedilen yeni dosya');
    });

    await test.step('Web + cihaz: alias eklenir; cihaz alias adıyla dosyayı çeker', async () => {
      await dashboard.openConfigApiTab(API, 'vault');
      await page.fill('#vault-alias-name', ALIAS);
      await page.selectOption('#vault-alias-target', FILE);
      await page.locator('#vault-alias-add').click();
      await expect(page.locator(`#vault-alias-card tr[data-alias="${ALIAS}"]`)).toContainText(FILE);
      await dashboard.snap('alias listesi');

      const got = await deviceFetch(ALIAS);
      expect(got.status).toBe(200);
      expect(got.text).toBe('renk=mor');
      a0 = got.version;
      expect(a0).toBeGreaterThan(0);
      expect(got.signed).toBe(true);
      // Bir dosyanın adı alias olamaz, alias'ın adıyla dosya yüklenemez.
      expect((await fresh.api(`${aliasApi}/${COPY}`, { method: 'PUT', body: { target: FILE } })).status).toBe(409);
      const shadow = await fetch(`${fresh.WEB_URL}${vaultApi}/${ALIAS}`, {
        method: 'PUT',
        headers: { 'X-API-Key': fresh.apiKey(), 'Content-Type': 'application/octet-stream', 'X-PinVault-Admin': '1' },
        body: 'gölge',
      });
      expect(shadow.status).toBe(409);
    });

    await test.step('Web + cihaz: dosya kaydedilince ve alias başka dosyaya çevrilince alias sürümü artar', async () => {
      await openEditor(FILE);
      await typeInEditor('renk=lacivert');
      await page.locator('#vault-edit-save').click();
      await expect(page.locator('#vault-edit-open')).toBeVisible();
      const afterSave = await deviceFetch(ALIAS, a0);
      expect(afterSave.text).toBe('renk=lacivert');
      expect(afterSave.version).toBe(a0 + 1);

      await openDetail(ALIAS);
      await expect(page.locator('#vault-alias-detail')).toBeVisible();
      await page.selectOption('#vault-alias-retarget', COPY);
      await page.locator('#vault-alias-retarget-save').click();
      await expect(page.locator('.section-title-main')).toContainText(COPY);
      await dashboard.snap('alias detayı: başka dosyaya çevrildi');

      const afterMove = await deviceFetch(ALIAS, a0 + 1);
      await attachText(testInfo, 'Alias sürümleri', `kaydet sonrası: v${afterSave.version} "${afterSave.text}"\nçevirme sonrası: v${afterMove.version} "${afterMove.text}"`);
      expect(afterMove.text).toBe('renk=turuncu'); // hedef dosyanın kendi sürümü başka, alias yine de ilerler
      expect(afterMove.version).toBe(a0 + 2);
      expect((await deviceFetch(COPY)).version).toBe(c0);
      expect((await deviceFetch(ALIAS, a0 + 2)).status).toBe(304);
    });

    await test.step('Web: Farklı kaydederken işaretlenen alias yeni dosyaya geçer', async () => {
      await openEditor(COPY);
      await typeInEditor('renk=pembe');
      await page.fill('#vault-edit-saveas-key', COPY2);
      await page.check(`.vault-edit-move-alias[value="${ALIAS}"]`);
      await page.locator('#vault-edit-saveas').click();
      await expect(page.locator('.section-title-main')).toContainText(COPY2);
      const got = await deviceFetch(ALIAS, a0 + 2);
      expect(got.text).toBe('renk=pembe');
      expect(got.version).toBe(a0 + 3);
      const list = await fresh.api(aliasApi);
      expect(list.json.find((a) => a.alias === ALIAS).target).toBe(COPY2);
    });

    await test.step('Web + cihaz: JSON dosyası renkli düzenleyicide açılır, biçimlendirilir, bozuksa uyarır', async () => {
      // Uzun sayı ve CRLF satır sonu: biçimlendirme ikisini de bozmamalı.
      const up = await fetch(`${fresh.WEB_URL}${vaultApi}/${JSONF}?policy=public&editable=true`, {
        method: 'PUT',
        headers: { 'X-API-Key': fresh.apiKey(), 'Content-Type': 'application/octet-stream', 'X-PinVault-Admin': '1' },
        body: '{"surum":12345678901234567890,\r\n"renk":"mavi","liste":[]}',
      });
      expect(up.status).toBe(200);
      const j0 = Number((await up.json()).version);

      await openEditor(JSONF);
      await expect(page.locator('#vault-edit-text .cm-property').first()).toBeVisible(); // renklendirme
      await expect(page.locator('#vault-edit-status')).toHaveText('JSON geçerli');
      await page.locator('#vault-edit-format').click();
      const formatted = '{\r\n  "surum": 12345678901234567890,\r\n  "renk": "mavi",\r\n  "liste": []\r\n}';
      await expect.poll(editorText).toBe(formatted);
      await dashboard.snap('JSON düzenleyici: biçimlendirildi');
      await page.locator('#vault-edit-save').click();
      await expect(page.locator('#vault-edit-open')).toBeVisible();
      const got = await deviceFetch(JSONF, j0);
      expect(got.version).toBe(j0 + 1);
      expect(got.text).toBe(formatted);

      // Bozuk JSON: satır altında yeri yazar; Biçimlendir çalışmaz; Kaydet önce sorar.
      await openEditor(JSONF);
      await typeInEditor('{"renk":}');
      await expect(page.locator('#vault-edit-status')).toContainText('JSON geçersiz');
      await attachText(testInfo, 'Bozuk JSON uyarısı', await page.locator('#vault-edit-status').innerText());
      await dashboard.snap('JSON düzenleyici: bozuk metin');
      await page.locator('#vault-edit-format').click();
      await expect(page.locator('.toast', { hasText: 'önce hatayı düzeltin' }).last()).toBeVisible();
      await page.locator('#vault-edit-save').click(); // onay kutusu sorar; test "Tamam" der
      await expect.poll(() => dashboard.lastDialog()).toContain('geçerli bir JSON değil');
      await expect(page.locator('#vault-edit-open')).toBeVisible();
      expect((await deviceFetch(JSONF)).text).toBe('{"renk":}');
    });

    await test.step('Web + cihaz: yeni dosya Metin sekmesindeki düzenleyiciyle yüklenir; JSON / XML denetlenir', async () => {
      const status = page.locator('#vault-upload-status');
      const submit = page.locator('form[data-action-submit="uploadVaultFile"] button[type="submit"]');
      const openText = async () => {
        await dashboard.openConfigApiTab(API, 'vault');
        await page.locator('#vault-tab-text').click();
        await expect(page.locator('#vault-upload-text .CodeMirror')).toBeVisible();
      };

      // JSON: adı .json; renklendirilir, geçerli der, Biçimlendir yükleneni değiştirir.
      await openText();
      await page.fill('#vault-upload-key', UPJSON);
      await page.selectOption('#vault-upload-policy', 'public');
      await dashboard.typeVaultUploadText('{"renk":"mavi","liste":[1,2],"bos":{}}');
      await expect(status).toHaveText('JSON geçerli');
      await expect(page.locator('#vault-upload-text .cm-property').first()).toBeVisible();
      await page.locator('#vault-upload-format').click();
      const formatted = '{\n  "renk": "mavi",\n  "liste": [\n    1,\n    2\n  ],\n  "bos": {}\n}';
      await expect.poll(() => dashboard.vaultUploadEditorText()).toBe(formatted);
      await dashboard.snap('Yükleme düzenleyicisi: JSON biçimlendirildi');
      await submit.click();
      await expect(dashboard.vaultFileRow(UPJSON)).toBeVisible();
      expect((await deviceFetch(UPJSON)).text).toBe(formatted);

      // Sekme değişince yazılan metin kalmaz: Dosya'ya geçip dönünce düzenleyici boş.
      await openText();
      await dashboard.typeVaultUploadText('[1]');
      await page.locator('#vault-tab-file').click();
      await page.locator('#vault-tab-text').click();
      await expect.poll(() => dashboard.vaultUploadEditorText()).toBe('');
      await expect(status).toHaveText('');

      // XML: tür adından gelir; yarım metinde yeri yazar, Biçimlendir yok, Yükle önce sorar.
      await page.fill('#vault-upload-key', UPXML);
      await page.selectOption('#vault-upload-policy', 'public');
      await dashboard.typeVaultUploadText('<ayar><renk>mavi</renk>');
      await expect(status).toContainText('XML geçersiz: satır 1');
      await expect(page.locator('#vault-upload-format')).toBeHidden();
      await expect(page.locator('#vault-upload-text .cm-tag').first()).toBeVisible();
      await attachText(testInfo, 'Yarım XML uyarısı', await status.innerText());
      await dashboard.snap('Yükleme düzenleyicisi: yarım XML');
      await submit.click(); // onay kutusu sorar; test "Tamam" der
      await expect.poll(() => dashboard.lastDialog()).toContain('geçerli bir XML değil');
      await expect(dashboard.vaultFileRow(UPXML)).toBeVisible();
      expect((await deviceFetch(UPXML)).text).toBe('<ayar><renk>mavi</renk>');

      // Adı JSON / XML demeyen düz metin "[" ile başlasa da soru sorulmadan yüklenir.
      await openText();
      await page.fill('#vault-upload-key', UPINI);
      await page.selectOption('#vault-upload-policy', 'public');
      await dashboard.typeVaultUploadText('[bolum]\nx=1');
      await expect(status).toContainText('JSON geçersiz'); // satır yine bilgi verir
      const asked = dashboard.dialogs.length;
      await submit.click();
      await expect(dashboard.vaultFileRow(UPINI)).toBeVisible();
      expect(dashboard.dialogs.length).toBe(asked);
      expect((await deviceFetch(UPINI)).text).toBe('[bolum]\nx=1');
    });

    await test.step('Web: Yeni Token cihaz kimliğini pencerede sorar ve nereden alınacağını yazar', async () => {
      await openDetail(JSONF);
      await expect(page.locator(`#tk-device-${JSONF.replace('.', '\\.')}`)).toHaveCount(0); // başlıktaki kutu kalktı
      const help = await page.evaluate(() => vaultTokenHelp().textContent);
      expect(help).toContain('ANDROID_ID');
      expect(help).toContain('identifierForVendor');
      await attachText(testInfo, 'Yeni Token penceresindeki açıklama', help);
      const token = await dashboard.generateVaultToken(API, JSONF, 'k13-cihaz-0001');
      expect(token.length).toBeGreaterThan(20);
      expect(dashboard.dialogs.join('\n')).toContain(`${JSONF} için yeni token`);
      await expect(page.locator('tbody tr', { hasText: 'k13-cihaz-0001' }).first()).toBeVisible();
    });

    await test.step('Web + cihaz: dosya silinince alias da silinir; aynı adla yeni dosya alias\'ı canlandırmaz', async () => {
      await dashboard.deleteVaultFile(API, COPY2);
      expect(dashboard.dialogs.join('\n')).toContain('bağlı alias varsa o da silinir');
      await expect(page.locator(`#vault-alias-card tr[data-alias="${ALIAS}"]`)).toHaveCount(0);
      await dashboard.snap('alias: dosyasıyla birlikte silindi');
      const gone = await deviceFetch(ALIAS);
      expect(gone.status).not.toBe(200);
      expect(gone.text).not.toContain('renk=');

      // Aylar sonra aynı adla, herkese açık, bambaşka bir dosya: alias'ı isteyen cihaz onu ALMAZ.
      const other = await fresh.api(`${vaultApi}/${COPY2}?policy=public`, {
        method: 'PUT', rawBody: 'baska-amac=1',
      });
      expect(other.status).toBe(200);
      const still = await deviceFetch(ALIAS);
      expect(still.status).not.toBe(200);
      expect(still.text).not.toContain('baska-amac');
      const audit = await fresh.api('/api/v1/audit-log?limit=200');
      expect(audit.text).toContain('vault_alias_set');
      expect(audit.text).toContain(`alias(es) ${ALIAS} removed with it`);
    });
  } finally {
    await fresh.api(`${aliasApi}/${ALIAS}`, { method: 'DELETE' }).catch(() => {});
    for (const key of [FILE, COPY, COPY2, JSONF, UPJSON, UPXML, UPINI]) {
      await fresh.api(`${vaultApi}/${key}`, { method: 'DELETE' }).catch(() => {});
    }
    await page.close();
  }
});
