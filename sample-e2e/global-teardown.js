// Testlerden sonra: cihazdaki geçici ağ kurallarını kaldır, host'u ayağa
// kaldır, ortam değişkeni ezmelerini geri al, temel pin durumuna dön, test
// vault dosyalarını sil, açtığımız emülatörü kapat. iOS: denetim dosyasındaki
// yönlendirmeleri sıfırla, UI sürücüsünü durdur, açtığımız simülatörü kapat.
const env = require('./lib/env');
const hostApi = require('./lib/hostApi');
const hostControl = require('./lib/hostControl');
const freshHost = require('./lib/freshHost');
const state = require('./lib/state');
const { createDevice } = require('./lib/device');

module.exports = async () => {
  // Kurulum ve yıkıcı sunucu senaryolarının kullandığı ikinci host örneği
  // (.local/host-fresh) tamamen silinir; ana host'a dokunulmaz.
  try {
    await freshHost.destroy();
  } catch (e) {
    console.warn(`[e2e] Geçici test sunucusu silinemedi: ${e.message}`);
  }

  const run = state.read();
  if (!run) return;
  // Only the device this run was given (never "the first one connected"); none in a
  // device-less run (E2E_NO_DEVICE=1).
  const device = run.serial ? createDevice(run.serial) : null;
  if (device) {
    try {
      if (device.isEmulator()) device.clearNetRules();
      // Gizli dosya senaryolarının geçici ekran kilidi PIN'i yarıda kalmışsa kaldır
      // (yalnızca emülatörde; PIN farklıysa locksettings dokunmaz).
      device.clearLeftoverScreenLock(env.SCREEN_LOCK_PIN);
    } catch {
      /* cihaz kapanmış olabilir */
    }
  }
  if (device && env.PLATFORM === 'ios') {
    try {
      require('./lib/iosDriver').stop({ udid: run.serial });
    } catch (e) {
      console.warn(`[e2e] iOS sürücüsü durdurulamadı: ${e.message}`);
    }
  }
  try {
    await hostControl.resetEnv();
    await hostApi.restoreBaseline(run.baseline);
    for (const key of Object.values(env.VAULT_KEYS)) {
      await hostApi.deleteVaultFile(env.VAULT_API, key);
      await hostApi.deleteVaultFile(env.MTLS_API, key);
    }
  } catch (e) {
    console.warn(`[e2e] Sunucu durumu geri yüklenemedi: ${e.message}`);
  }
  if (device && run.booted && process.env.E2E_KEEP_EMULATOR !== '1') {
    try {
      device.shutdown();
    } catch {
      /* zaten kapalı */
    }
  }
  state.clear();
};
