// PinVault dashboard — Setup wizard: the server's production checklist and the
// app's PinVault configuration, generated from this server's public values.
// Classic scripts sharing one global scope, loaded in order by index.html.
//
// Server settings: the non-secret ones are changed in the Settings card and
// saved for the next start (`/api/v1/server-settings`; a restart applies them);
// secrets, ports and test switches stay `.env` lines. The app code it
// generates holds only public values (pins, public keys, ports). The "how to"
// steps under every row and the "next steps" after the code: app-setup-howto.js.

Object.assign(i18n.tr, {
  navSetup: 'Kurulum Sihirbazı',
  setupTitle: 'Kurulum Sihirbazı',
  setupSub: 'Sunucunun üretime hazır olup olmadığını gösterir ve uygulamanın PinVault ayarlarını bu sunucunun değerleriyle üretir.',
  setupStepServer: '1 · Sunucu', setupStepApp: '3 · Uygulama', setupStepCode: '4 · Kod',
  setupReady: '{0} / {1} madde hazır',
  setupReadOnly: 'Sunucu ayarları açılışta ortam değişkenlerinden okunur. Sihirbaz onları değiştirmez: aşağıdaki satırları .env dosyasına yazıp sunucuyu yeniden başlat.',
  setupColCheck: 'Kontrol', setupColNow: 'Şu an', setupColFix: '.env',
  setupAllEnv: 'Önerilen .env satırları', setupNoFix: 'Değişiklik gerekmiyor.',
  setupCopy: 'Kopyala', setupNext: 'İleri →', setupBack: '← Geri',
  setupLevel_ok: 'HAZIR', setupLevel_warn: 'UYARI', setupLevel_fail: 'EKSİK',
  setup_admin_auth: 'Yönetici kimliği', setup_admin_auth_why: 'Her yöneticinin kendi anahtarı olmalı; ortak API_KEY kimin ne yaptığını göstermez.',
  setup_approvals: 'İki kişi onayı', setup_approvals_why: 'Pin değişikliği ikinci bir yöneticinin onayını beklesin.',
  setup_webhook: 'Güvenlik bildirimleri', setup_webhook_why: 'Pin değişikliği, iptal ve reddedilen anahtar anında bir kanala düşsün.',
  setup_management_tls: 'Yönetim paneli TLS', setup_management_tls_why: 'Yönetici anahtarı ağda düz metin gitmesin.',
  setup_test_hooks: 'Test uçları', setup_test_hooks_why: 'Yalnızca testler içindir; üretimde kapalı olmalı.',
  setup_demo_secrets: 'Demo parolaları', setup_demo_secrets_why: 'Keystore, vault ve imza anahtarı parolaları kaynak koddaki demo değerlerle çalışıyor.',
  setup_signers: 'Config imzalayıcıları', setup_signers_why: 'Pin\'leri imzalayan anahtar çalınırsa saldırgan istediği pin\'i yayınlar. En az iki imzalayıcı, biri bu diskte olmayan.',
  setup_recovery_keys: 'Kurtarma anahtarları', setup_recovery_keys_why: 'İmza anahtarını uygulama güncellemesi olmadan döndürmek ve iptal etmek için.',
  setup_published_key_set: 'Yayınlanmış anahtar seti', setup_published_key_set_why: 'Telefonların okumadığı bir anahtar ya da boş giriş varsa güncellenen uygulamalar seti ve onu taşıyan her config\'i reddeder. Uygulama güncellemesinden önce yeni sürümü yayınlayın.',
  setup_config_ttl: 'Config ömrü', setup_config_ttl_why: 'Config API\'yi engelleyen biri cihazı en fazla bu süre eski pin\'lerde tutabilir.',
  setup_live_check: 'Canlı sertifika kontrolü', setup_live_check_why: 'Host\'un sunmadığı pin\'leri yayınlamayı engeller.',
  setup_enrollment_mode: 'Kayıt modu', setup_enrollment_mode_why: 'open modunda cihaz kimliği söyleyen herkes kayıt olur.',
  setup_attestation: 'Kayıtta donanım belgesi', setup_attestation_why: 'Token\'ı ele geçiren bir script ya da emülatör kayıt olamasın; anahtar gerçek telefonda, senin uygulamanda üretilmiş olsun.',
  setup_attestation_revocation: 'Belge iptal listesi', setup_attestation_revocation_why: 'Google\'ın iptal ettiği belge anahtarları geçmesin.',
  setup_p12: 'Sunucuda üretilen anahtar', setup_p12_why: 'Özel anahtar hiç ağdan geçmesin; cihaz kendi anahtarıyla CSR göndersin.',
  setup_integrity: 'Cihaz bütünlüğü (Play Integrity)', setup_integrity_why: 'Root\'lu ya da kancalanmış cihaz, Play dışından kurulmuş uygulama kayıt olamasın. Karar sunucuda verilir, cihazda atlatılamaz.',
  // Settings changed from the panel (server-settings.json, applied at the next start)
  setsTitle: 'Ayarlar',
  setsHint: 'Değiştir ve kaydet. Sunucu ayarları açılırken okur: kaydettiklerin sunucu yeniden başlayınca geçerli olur. Parolalar, gizli anahtarlar ve portlar burada yok; onlar .env dosyasında kalır.',
  setsSave: 'Kaydet', setsSaved: 'Kaydedildi. Sunucu yeniden başlayınca geçerli olacak.', setsNoChange: 'Değişiklik yok.',
  setsNotSaved: 'Kaydedilmedi: {0}', setsDefault: 'Varsayılan ({0})', setsDefaultEmpty: 'Varsayılan (boş)', setsOn: 'Açık',
  setsNow: 'Şu an: {0}', setsNext: 'Yeniden başlayınca: {0}', setsUnset: 'varsayılan',
  setsLocked: '.env dosyasında (ortam değişkeni) sabit; buradan değiştirilemez.',
  setsPending: 'Kaydedilen değişiklikler sunucu yeniden başlayınca geçerli olacak.',
  setsRestart: 'Şimdi yeniden başlat', setsRestartConfirm: 'Sunucu birkaç saniye kapanıp açılacak; o sırada telefonlar bağlanamaz. Devam edilsin mi?',
  setsNoSupervisor: 'Bu sunucu kendini yeniden başlatamıyor: sunucuyu durdurup tekrar çalıştır.',
  setsRestarting: 'Sunucu yeniden başlatılıyor…', setsRestarted: 'Sunucu yeniden başladı; ayarlar geçerli.',
  setsRestartSlow: 'Sunucu henüz cevap vermiyor; birazdan sayfayı yenile.',
  setsRejected: 'Panelden kaydedilen ayarlar sunucuyu başlatmadı, bu yüzden uygulanmadı. Neden: {0}', setsDismiss: 'Tamam',
  setsFromPanel: 'Ayarlardan ↓',
  setupFromPanelHint: '"Ayarlardan" işaretli maddeleri aşağıdaki Ayarlar kartından değiştirebilirsin. Parola ve gizli anahtar gibi diğerleri yalnızca .env dosyasından değişir.',
  setsGroup_governance: 'Değişiklik denetimi ve onay', setsGroup_config: 'Config', setsGroup_devices: 'Cihazlar ve kayıt',
  setsGroup_attestation: 'Atestasyon (uygulamanın ve telefonun düzenli kontrolü)', setsGroup_setup: 'Uygulama koduna yazılan adres',
  setsChoice_off: 'Kapalı', setsChoice_warn: 'Uyarı ver', setsChoice_enforce: 'Engelle', setsChoice_on: 'Açık',
  setsChoice_token: 'Yalnızca token ile', setsChoice_open: 'Açık (token gerekmez)', setsChoice_strict: 'Sıkı', setsChoice_lenient: 'Hoşgörülü', setsChoice_production: 'Üretim (kritik bayraklar kodda reddedilir)',
  sets_PIN_CHANGE_APPROVALS: 'Pin değişikliği için gereken yönetici sayısı', sets_PIN_CHANGE_APPROVALS_why: '2 ve üstünde pin, host ve sertifika değişiklikleri (bu ayarlar dahil) başka bir yöneticinin onayını bekler. Her yöneticinin kendi anahtarı gerekir (ADMIN_KEYS).',
  sets_PIN_LIVE_CHECK: 'Canlı sertifika kontrolü', sets_PIN_LIVE_CHECK_why: 'Pin kaydedilmeden önce host\'un şu an sunduğu sertifika yeni listede mi diye bakılır. Uyarı ver: kaydeder ama uyarır. Engelle: kaydetmez.',
  sets_CONFIG_TTL_SECONDS: 'Config ömrü (saniye)', sets_CONFIG_TTL_SECONDS_why: 'Telefon imzalı config\'i en fazla bu kadar geçerli sayar. Kısa olursa sunucuya ulaşamayan telefon daha erken durur; uzun olursa eski pin\'ler daha uzun kullanılabilir. 86400 = 1 gün.',
  sets_CONFIG_API_ADMIN_ROUTES: 'Telefonların bağlandığı portlarda yönetim işlemleri', sets_CONFIG_API_ADMIN_ROUTES_why: 'Kapalı: yönetim yalnızca yönetim portundan yapılır, telefonların ulaştığı portlar yalnızca cihaz isteklerine cevap verir. Üretimde kapalı önerilir.',
  sets_ENROLLMENT_MODE: 'Cihaz kaydı', sets_ENROLLMENT_MODE_why: 'Yalnızca token ile: panelden üretilen token olmadan kimse kayıt olamaz. Açık: cihaz kimliğini söyleyen her telefon kayıt olur; yalnızca deneme içindir.',
  sets_CLIENT_CERT_TTL_DAYS: 'Cihaz sertifikasının ömrü (gün)', sets_CLIENT_CERT_TTL_DAYS_why: 'Telefonun mTLS sertifikası bu süre dolmadan yenilenir. En fazla 825.',
  sets_HOST_CLIENT_CERT_REQUIRE_GRANT: 'Host istemci sertifikası yalnızca izin verilen cihazlara', sets_HOST_CLIENT_CERT_REQUIRE_GRANT_why: 'Bir host\'un istemci sertifikası (bütün telefonların paylaştığı tek özel anahtar) yalnızca o host için izin verilmiş cihazlara verilir.',
  sets_ENROLLMENT_ATTESTATION: 'Kayıtta donanım belgesi', sets_ENROLLMENT_ATTESTATION_why: 'Telefonun anahtarının gerçek bir telefonda, senin uygulamanda üretildiğini gösteren Android belgesi istenir. Engelle için paket adı ve imza parmak izi gerekir.',
  sets_USER_AUTH_ATTESTATION: 'Ekran kilidi anahtarında donanım belgesi', sets_USER_AUTH_ATTESTATION_why: 'Ekran kilidiyle açılan dosyaların anahtarı için aynı kontrol. Engelle için paket adı ve imza parmak izi gerekir.',
  sets_INTEGRITY_VERIFICATION: 'Kayıtta Play Integrity kontrolü', sets_INTEGRITY_VERIFICATION_why: 'Kayıt isteğindeki Play Integrity token\'ı sunucuda doğrulanır. Doğrulayan komut (INTEGRITY_VERIFIER_COMMAND) .env dosyasında tanımlı olmalı.',
  sets_ATTESTATION_PACKAGE_NAMES: 'Uygulamanın paket adı', sets_ATTESTATION_PACKAGE_NAMES_why: 'Donanım belgesinde aranacak paket adı, örneğin com.sirket.uygulama. Birden fazlaysa virgülle ayır.',
  sets_ATTESTATION_SIGNER_SHA256: 'Uygulama imza sertifikasının SHA-256 parmak izi', sets_ATTESTATION_SIGNER_SHA256_why: 'Release imza sertifikasının SHA-256 değeri (keytool ya da apksigner gösterir). Birden fazlaysa virgülle ayır.',
  sets_ATTESTATION_ENABLED: 'Atestasyon', sets_ATTESTATION_ENABLED_why: 'Uygulama birkaç dakikada bir kendini ve telefonu ölçüp imzalı bir rapor gönderir; sunucu politikaya göre karar verir, geçen telefona PinVault-Token verir.',
  sets_ATTESTATION_KEY_POLICY: 'Atestasyon anahtarının ilk kaydında donanım belgesi', sets_ATTESTATION_KEY_POLICY_why: 'Kapalı: ilk gelen anahtar kabul edilir. Uyarı ver: belge varsa kontrol edilir. Engelle: belgesiz anahtar kaydedilmez (paket adı ve parmak izi gerekir).',
  sets_ATTESTATION_POLICY_DEFAULT: 'Varsayılan politika', sets_ATTESTATION_POLICY_DEFAULT_why: 'Kendi politikası olmayan Config API\'ler için. Sıkı: root, emülatör, debugger ve kanca reddedilir. Hoşgörülü: hepsi yalnızca uyarı (önce telefonları ölçmek için).',
  sets_ATTESTATION_TOKEN_TTL_SECONDS: 'PinVault-Token ömrü (saniye)', sets_ATTESTATION_TOKEN_TTL_SECONDS_why: 'Kontrolden geçen telefona verilen token\'ın geçerlilik süresi.',
  sets_ATTESTATION_INTERVAL_SECONDS: 'Atestasyon aralığı (saniye)', sets_ATTESTATION_INTERVAL_SECONDS_why: 'Uygulamanın raporu ne sıklıkla yeniden göndereceği.',
  sets_ATTESTATION_REVEAL_REASONS: 'Reddedilen telefona nedeni söyle', sets_ATTESTATION_REVEAL_REASONS_why: 'Kapalıyken telefon yalnızca bir kod (ARC) görür; nedeni panelde görünür.',
  sets_MOCK_HOST_REQUIRE_TOKEN: 'Mock host\'lar token istesin', sets_MOCK_HOST_REQUIRE_TOKEN_why: 'Test için kurulan mock host\'lar geçerli PinVault-Token taşımayan isteği reddeder, senin API\'n gibi.',
  sets_PINVAULT_TOKEN_ALG: 'PinVault-Token imzası', sets_PINVAULT_TOKEN_ALG_why: 'ES256: token\'ı yalnızca sunucudaki özel anahtar imzalar, API\'lerin açık anahtarla doğrular (/api/v1/attestation/jwks); bir API ele geçirilse de token üretilemez. HS256: imzalayan ve doğrulayan aynı ortak sır; yalnızca henüz geçmemiş API\'ler için.',
  sets_MOCK_HOST_TOKEN_AUDIENCES: 'Mock host\'ların kabul ettiği Config API\'ler', sets_MOCK_HOST_TOKEN_AUDIENCES_why: 'Token\'ın hangi Config API için verildiği (aud), virgülle. Boş: bu sunucunun çalışan bütün Config API\'leri.',
  sets_PINVAULT_TOKEN_REQUIRE_PROOF: 'Token istek başına kanıt istesin', sets_PINVAULT_TOKEN_REQUIRE_PROOF_why: 'Token\'ın yanında her istek için cihaz anahtarıyla imzalı PinVault-Proof istenir; cihazdan çalınan token tek başına işe yaramaz.',
  sets_ATTESTATION_FRESH_INTERVAL_SECONDS: 'Taze atestasyon aralığı (sn)', sets_ATTESTATION_FRESH_INTERVAL_SECONDS_why: 'Android cihaz bu aralıkla, yalnızca o tur için üretilmiş bir anahtarın donanım zincirini gönderir; kayıttaki önyükleme, kilit ve yama bilgisi tazelenir. 0 kapalı; önerilen 86400 (günde bir).',
  sets_ATTESTATION_FRESH_GRACE_SECONDS: 'Taze atestasyon toleransı (sn)', sets_ATTESTATION_FRESH_GRACE_SECONDS_why: 'Aralık dolduktan sonra çevrimdışı cihaza tanınan ek süre; sonunda fresh_attestation_overdue yükselir. Varsayılan 259200 (72 saat).',
  sets_PINVAULT_TOKEN_ANOMALY: 'Token anomalisi (mock host\'lar)', sets_PINVAULT_TOKEN_ANOMALY_why: 'Mock host\'lar her cihazın token kullanımını 10 dakikalık pencerelerde sayar; sınırı aşan cihaz bildirilir ve sonraki turlarında token_anomaly yükselir. warn: istek yine karşılanır; refuse: pencere bitene kadar 429.',
  sets_PINVAULT_TOKEN_ANOMALY_MAX_ADDRESSES: 'Anomali: en çok adres', sets_PINVAULT_TOKEN_ANOMALY_MAX_ADDRESSES_why: 'Bir cihazın token\'ı bir pencerede bundan fazla farklı adresten gelirse anomali sayılır.',
  sets_PINVAULT_TOKEN_ANOMALY_MAX_REQUESTS: 'Anomali: en çok istek', sets_PINVAULT_TOKEN_ANOMALY_MAX_REQUESTS_why: 'Bir cihazın bir pencerede bundan fazla isteği anomali sayılır (varsayılan 1200 = sürekli saniyede 2).',
  sets_ATTESTATION_ANOMALY_TTL_SECONDS: 'Anomali bayrağı süresi (sn)', sets_ATTESTATION_ANOMALY_TTL_SECONDS_why: 'Bildirilen bir cihazın turları bu süre boyunca token_anomaly yükseltir; yönetici daha önce temizleyebilir.',
  sets_SETUP_PUBLIC_HOST: 'Telefonların sunucuya ulaştığı adres', sets_SETUP_PUBLIC_HOST_why: 'Sihirbazın uygulama koduna yazdığı adres. Boşsa panelin açıldığı adres kullanılır.',
  sets_SETUP_PUBLIC_PORTS: 'Port eşlemesi', sets_SETUP_PUBLIC_PORTS_why: 'Sunucu Docker ya da bir proxy arkasındaysa: sunucunun dinlediği port ile telefonun bağlandığı port, örneğin 8081:6651,8092:6652.',
  setupAppIntro: 'Uygulamanın bağlanacağı Config API\'yi ve açılacak korumaları seç. Kod bir sonraki adımda.',
  setupApi: 'Config API', setupHost: 'Uygulamanın bağlanacağı adres (host ya da IP)',
  setupHostHint: 'Telefonun sunucuya ulaştığı adres. Pin\'ler bu ada yazılır.',
  setupEnrollApi: 'Kayıt için TLS Config API', setupEnrollApiHint: 'mTLS bloğunda sertifikası olmayan cihaz kaydı bu adrese yapar.',
  setupLang: 'Dil', setupStopped: 'durdurulmuş',
  setupOptSigned: 'İmzalı config (sunucunun imza anahtarları)',
  setupOptScope: 'Config\'i bu Config API\'ye bağla (serverScope)',
  setupOptRecovery: 'İmza anahtarı döndürme (recoveryPublicKeys)',
  setupOptClientCa: 'İstemci CA\'sını pin\'le (clientCaPins)',
  setupOptRecoveryDoor: 'Süresi dolan sertifikayı kurtarma kapısından yenile',
  setupOptGuard: 'Ortam kontrolü (environmentGuard: root / kanca tespitinin kararı)',
  setupOptIntegrity: 'Kayıtta Play Integrity token\'ı gönder (integrityTokenProvider)',
  setupOptUnlocked: 'Anahtarlar yalnızca telefon kilidi açıkken çalışsın (requireUnlockedDevice)',
  setupOptWipe: 'Cihaz iptal edilince dosyaları sil (wipeVaultFilesOnRevocation)',
  setupOptOffline: 'Vault dosyalarının çevrimdışı ömrü (gün, 0 = sınırsız)',
  setupOptUpdate: 'Pin güncelleme aralığı (saat)',
  setupOptCaTrust: 'Pin + sistem CA onayı istenecek host\'lar (virgülle; requireCaTrust)',
  setupCodeIntro: 'Bu kodu uygulamanın Application sınıfına koy. Değerler bu sunucudan geldi; sertifika ya da imza anahtarı değişirse sihirbazı yeniden çalıştır.',
  setupNotes: 'Notlar',
  setupNoteIntegrityOff: 'Sunucuda INTEGRITY_VERIFICATION kapalı: uygulama token gönderir ama sunucu bakmaz. 1. adımdaki satırları ekle.',
  setupNoteIntegrityDeps: 'integrityTokenProvider için uygulamaya com.google.android.play:integrity bağımlılığını ekle ve StandardIntegrityTokenProvider\'ı açılışta bir kez hazırla.',
  setupNoteIntegrityDepsSwift: 'App Attest için uygulamaya App Attest yeteneğini (com.apple.developer.devicecheck.appattest-environment) ekle; sunucuda APP_ATTEST_APP_IDS ve APP_ATTEST_ROOT_CA_FILE ayarlı olmalı. Simülatörde App Attest yok: kayıt jetonsuz yapılır.',
  setupNoteGuard: 'environmentGuard içine kendi tespitini bağla (RASP ürünü, RootBeer). PinVault kendisi tespit yapmaz; uygulama içindeki kontrol atlatılabilir, asıl karar sunucudaki bütünlük doğrulamasıdır.',
  setupNoteNoSigning: 'Sunucuda imza anahtarı bulunamadı: config imzasız kalır. Bu üretim için uygun değil.',
  setupNoteMtls: 'mTLS Config API: cihaz ilk açılışta init\'ten önce kayıt olmalı (kod sonunda).',
  setupNoteAttestation: 'Sunucu kayıtta donanım belgesi istiyor ({0}). Emülatörler yazılım köküyle belge üretir; test cihazlarını warn modundaki bir sunucuya kaydet.',
  setupNoteHostIp: 'Adres olarak IP verdin: telefon sunucuya bu IP ile ulaşmalı. Sertifika "{0}" adına kesilmiş; PinVault host adını değil pin\'i doğrular.',
  setupLoadError: 'Kurulum bilgisi alınamadı'
});

Object.assign(i18n.en, {
  // Settings changed from the panel (server-settings.json, applied at the next start)
  setsTitle: 'Settings',
  setsHint: 'Change and save. The server reads its settings when it starts: what you save applies after a restart. Passwords, secret keys and ports are not here; they stay in the .env file.',
  setsSave: 'Save', setsSaved: 'Saved. Applies when the server restarts.', setsNoChange: 'Nothing changed.',
  setsNotSaved: 'Not saved: {0}', setsDefault: 'Default ({0})', setsDefaultEmpty: 'Default (empty)', setsOn: 'On',
  setsNow: 'Now: {0}', setsNext: 'After restart: {0}', setsUnset: 'default',
  setsLocked: 'Fixed in the .env file (environment variable); cannot be changed here.',
  setsPending: 'Saved changes apply when the server restarts.',
  setsRestart: 'Restart now', setsRestartConfirm: 'The server goes down for a few seconds; phones cannot connect meanwhile. Continue?',
  setsNoSupervisor: 'This server cannot restart itself: stop it and start it again.',
  setsRestarting: 'Restarting the server…', setsRestarted: 'The server restarted; the settings apply.',
  setsRestartSlow: 'The server does not answer yet; reload the page in a moment.',
  setsRejected: 'Settings saved from the panel stopped the server from starting, so they were not applied. Reason: {0}', setsDismiss: 'OK',
  setsFromPanel: 'In Settings ↓',
  setupFromPanelHint: 'Items marked "In Settings" can be changed in the Settings card below. The others, such as passwords and secret keys, change only in the .env file.',
  setsGroup_governance: 'Change control and approval', setsGroup_config: 'Config', setsGroup_devices: 'Devices and enrollment',
  setsGroup_attestation: 'Attestation (regular check of the app and the phone)', setsGroup_setup: 'Address written into the app code',
  setsChoice_off: 'Off', setsChoice_warn: 'Warn', setsChoice_enforce: 'Block', setsChoice_on: 'On',
  setsChoice_token: 'Token only', setsChoice_open: 'Open (no token)', setsChoice_strict: 'Strict', setsChoice_lenient: 'Lenient', setsChoice_production: 'Production (critical flags rejected in code)',
  sets_PIN_CHANGE_APPROVALS: 'Admins needed for a pin change', sets_PIN_CHANGE_APPROVALS_why: 'At 2 or more, pin, host and certificate changes (these settings included) wait for another admin. Every admin needs a personal key (ADMIN_KEYS).',
  sets_PIN_LIVE_CHECK: 'Live certificate check', sets_PIN_LIVE_CHECK_why: 'Before pins are saved, the certificate the host serves now must be in the new list. Warn: saves and warns. Block: does not save.',
  sets_CONFIG_TTL_SECONDS: 'Config lifetime (seconds)', sets_CONFIG_TTL_SECONDS_why: 'A phone treats a signed config as valid for at most this long. Shorter: a phone that cannot reach the server stops sooner; longer: old pins stay usable longer. 86400 = 1 day.',
  sets_CONFIG_API_ADMIN_ROUTES: 'Admin actions on the ports phones use', sets_CONFIG_API_ADMIN_ROUTES_why: 'Off: administration happens on the management port only; the ports phones reach answer device requests only. Recommended off in production.',
  sets_ENROLLMENT_MODE: 'Device enrollment', sets_ENROLLMENT_MODE_why: 'Token only: nobody enrolls without a token made in the panel. Open: any phone that names its device id enrolls; for trials only.',
  sets_CLIENT_CERT_TTL_DAYS: 'Device certificate lifetime (days)', sets_CLIENT_CERT_TTL_DAYS_why: 'The phone\'s mTLS certificate is renewed before this runs out. At most 825.',
  sets_HOST_CLIENT_CERT_REQUIRE_GRANT: 'Host client certificate only to allowed devices', sets_HOST_CLIENT_CERT_REQUIRE_GRANT_why: 'A host\'s client certificate (one private key every phone shares) goes only to devices allowed for that host.',
  sets_ENROLLMENT_ATTESTATION: 'Hardware attestation at enrollment', sets_ENROLLMENT_ATTESTATION_why: 'The Android proof that the phone\'s key was made on a real phone, in your app. Block needs the package name and the signing fingerprint.',
  sets_USER_AUTH_ATTESTATION: 'Hardware attestation for the screen-lock key', sets_USER_AUTH_ATTESTATION_why: 'The same check for the key of files opened with the screen lock. Block needs the package name and the signing fingerprint.',
  sets_INTEGRITY_VERIFICATION: 'Play Integrity check at enrollment', sets_INTEGRITY_VERIFICATION_why: 'The enrollment\'s Play Integrity token is verified on the server. The verifying command (INTEGRITY_VERIFIER_COMMAND) must be set in the .env file.',
  sets_ATTESTATION_PACKAGE_NAMES: 'App package name', sets_ATTESTATION_PACKAGE_NAMES_why: 'The package name attestation must show, e.g. com.company.app. Separate several with commas.',
  sets_ATTESTATION_SIGNER_SHA256: 'SHA-256 fingerprint of the app signing certificate', sets_ATTESTATION_SIGNER_SHA256_why: 'The SHA-256 of the release signing certificate (keytool or apksigner prints it). Separate several with commas.',
  sets_ATTESTATION_ENABLED: 'Attestation', sets_ATTESTATION_ENABLED_why: 'Every few minutes the app measures itself and the phone and sends a signed report; the server decides by policy and gives a passing phone a PinVault-Token.',
  sets_ATTESTATION_KEY_POLICY: 'Hardware attestation at the attestation key\'s first registration', sets_ATTESTATION_KEY_POLICY_why: 'Off: the first key is trusted. Warn: checked when there is a proof. Block: no key without a proof (needs the package name and fingerprint).',
  sets_ATTESTATION_POLICY_DEFAULT: 'Default policy', sets_ATTESTATION_POLICY_DEFAULT_why: 'For Config APIs without a policy of their own. Strict: root, emulators, debuggers and hooks are rejected. Lenient: all of them only warn (to measure phones first).',
  sets_ATTESTATION_TOKEN_TTL_SECONDS: 'PinVault-Token lifetime (seconds)', sets_ATTESTATION_TOKEN_TTL_SECONDS_why: 'How long the token a passing phone gets stays valid.',
  sets_ATTESTATION_INTERVAL_SECONDS: 'Attestation interval (seconds)', sets_ATTESTATION_INTERVAL_SECONDS_why: 'How often the app sends its report again.',
  sets_ATTESTATION_REVEAL_REASONS: 'Tell a rejected phone why', sets_ATTESTATION_REVEAL_REASONS_why: 'Off: the phone sees only a code (ARC); the reason shows in the panel.',
  sets_MOCK_HOST_REQUIRE_TOKEN: 'Mock hosts require a token', sets_MOCK_HOST_REQUIRE_TOKEN_why: 'The mock hosts set up for tests refuse requests without a valid PinVault-Token, as your API would.',
  sets_PINVAULT_TOKEN_ALG: 'PinVault-Token signature', sets_PINVAULT_TOKEN_ALG_why: 'ES256: only the private key on the server signs tokens, your APIs verify with the public key (/api/v1/attestation/jwks); a compromised API cannot mint tokens. HS256: one shared secret signs and verifies; only for APIs not moved yet.',
  sets_MOCK_HOST_TOKEN_AUDIENCES: 'Config APIs the mock hosts accept', sets_MOCK_HOST_TOKEN_AUDIENCES_why: 'The Config API the token was issued for (aud), comma-separated. Empty: every Config API this server runs.',
  sets_PINVAULT_TOKEN_REQUIRE_PROOF: 'Token needs a proof per request', sets_PINVAULT_TOKEN_REQUIRE_PROOF_why: 'Every request carries a PinVault-Proof signed by the device key besides the token; a token lifted from the device is useless on its own.',
  sets_ATTESTATION_FRESH_INTERVAL_SECONDS: 'Fresh attestation interval (s)', sets_ATTESTATION_FRESH_INTERVAL_SECONDS_why: 'An Android device sends, this often, the hardware chain of a key made for that round only; the boot, lock and patch facts on record are refreshed. 0 is off; 86400 (daily) recommended.',
  sets_ATTESTATION_FRESH_GRACE_SECONDS: 'Fresh attestation grace (s)', sets_ATTESTATION_FRESH_GRACE_SECONDS_why: 'Extra time an offline device gets after the interval; then fresh_attestation_overdue is raised. Default 259200 (72 hours).',
  sets_PINVAULT_TOKEN_ANOMALY: 'Token anomalies (mock hosts)', sets_PINVAULT_TOKEN_ANOMALY_why: 'The mock hosts count each device\'s token use in 10-minute windows; a device over a limit is reported and its next rounds raise token_anomaly. warn: the request is still served; refuse: 429 until the window ends.',
  sets_PINVAULT_TOKEN_ANOMALY_MAX_ADDRESSES: 'Anomaly: most addresses', sets_PINVAULT_TOKEN_ANOMALY_MAX_ADDRESSES_why: 'A device whose token comes from more distinct addresses than this in a window is an anomaly.',
  sets_PINVAULT_TOKEN_ANOMALY_MAX_REQUESTS: 'Anomaly: most requests', sets_PINVAULT_TOKEN_ANOMALY_MAX_REQUESTS_why: 'More requests than this from one device in a window is an anomaly (default 1200 = 2 per second, sustained).',
  sets_ATTESTATION_ANOMALY_TTL_SECONDS: 'Anomaly flag lifetime (s)', sets_ATTESTATION_ANOMALY_TTL_SECONDS_why: 'A reported device\'s rounds raise token_anomaly this long; an administrator can clear it sooner.',
  sets_SETUP_PUBLIC_HOST: 'Address phones reach the server at', sets_SETUP_PUBLIC_HOST_why: 'The address the wizard writes into the app code. Empty: the address the panel was opened at.',
  sets_SETUP_PUBLIC_PORTS: 'Port mapping', sets_SETUP_PUBLIC_PORTS_why: 'When the server is behind Docker or a proxy: the port it listens on and the port phones connect to, e.g. 8081:6651,8092:6652.',
  navSetup: 'Setup Wizard',
  setupTitle: 'Setup Wizard',
  setupSub: 'Shows whether the server is ready for production and generates the app\'s PinVault configuration from this server\'s values.',
  setupStepServer: '1 · Server', setupStepApp: '3 · App', setupStepCode: '4 · Code',
  setupReady: '{0} of {1} items ready',
  setupReadOnly: 'Server settings are environment values read at start-up. The wizard does not change them: add the lines below to .env and restart the server.',
  setupColCheck: 'Check', setupColNow: 'Now', setupColFix: '.env',
  setupAllEnv: 'Suggested .env lines', setupNoFix: 'Nothing to change.',
  setupCopy: 'Copy', setupNext: 'Next →', setupBack: '← Back',
  setupLevel_ok: 'READY', setupLevel_warn: 'WARNING', setupLevel_fail: 'MISSING',
  setup_admin_auth: 'Admin identity', setup_admin_auth_why: 'Each admin should have their own key; a shared API_KEY does not show who did what.',
  setup_approvals: 'Two-person approval', setup_approvals_why: 'A pin change should wait for a second admin.',
  setup_webhook: 'Security notifications', setup_webhook_why: 'Pin changes, revocations and refused keys reach a channel as they happen.',
  setup_management_tls: 'Admin panel over TLS', setup_management_tls_why: 'The admin key should not cross the network in plain text.',
  setup_test_hooks: 'Test endpoints', setup_test_hooks_why: 'For tests only; off in production.',
  setup_demo_secrets: 'Demo passwords', setup_demo_secrets_why: 'Keystore, vault and signing key passwords are the demo values from the source code.',
  setup_signers: 'Config signers', setup_signers_why: 'Whoever steals the key that signs pins can publish any pin. At least two signers, one not on this disk.',
  setup_recovery_keys: 'Recovery keys', setup_recovery_keys_why: 'Rotate and revoke the signing key without an app update.',
  setup_published_key_set: 'Published key set', setup_published_key_set_why: 'With a key phones do not read, or an empty entry, updated apps refuse the set and every config that carries it. Publish the next version before the app update.',
  setup_config_ttl: 'Config lifetime', setup_config_ttl_why: 'Someone blocking the Config API can hold a device on old pins for at most this long.',
  setup_live_check: 'Live certificate check', setup_live_check_why: 'Refuses to publish pins the host does not serve.',
  setup_enrollment_mode: 'Enrollment mode', setup_enrollment_mode_why: 'In open mode anyone naming a device id enrolls.',
  setup_attestation: 'Key attestation at enrollment', setup_attestation_why: 'A script or emulator holding a token cannot enroll: the key must be made on a real phone, by your app.',
  setup_attestation_revocation: 'Attestation revocation list', setup_attestation_revocation_why: 'Attestation keys Google revoked do not pass.',
  setup_p12: 'Server-made keys', setup_p12_why: 'No private key crosses the network; the device sends a CSR over its own key.',
  setup_integrity: 'Device integrity (Play Integrity)', setup_integrity_why: 'A rooted or hooked device, or an app not installed from Play, cannot enroll. The server decides; the device cannot bypass it.',
  setupAppIntro: 'Pick the Config API the app connects to and the protections to turn on. The code is in the next step.',
  setupApi: 'Config API', setupHost: 'Address the app connects to (host or IP)',
  setupHostHint: 'The address the phone reaches the server at. Pins are filed under it.',
  setupEnrollApi: 'TLS Config API for enrollment', setupEnrollApiHint: 'A device without a certificate enrolls here for the mTLS block.',
  setupLang: 'Language', setupStopped: 'stopped',
  setupOptSigned: 'Signed configs (the server\'s signing keys)',
  setupOptScope: 'Bind configs to this Config API (serverScope)',
  setupOptRecovery: 'Signing-key rotation (recoveryPublicKeys)',
  setupOptClientCa: 'Pin the client CA (clientCaPins)',
  setupOptRecoveryDoor: 'Renew an expired certificate through the recovery door',
  setupOptGuard: 'Environment check (environmentGuard: your root / hooking detection\'s verdict)',
  setupOptIntegrity: 'Send a Play Integrity token at enrollment (integrityTokenProvider)',
  setupOptUnlocked: 'Keys work only while the phone is unlocked (requireUnlockedDevice)',
  setupOptWipe: 'Delete files when the device is revoked (wipeVaultFilesOnRevocation)',
  setupOptOffline: 'Offline lifetime of vault files (days, 0 = unlimited)',
  setupOptUpdate: 'Pin update interval (hours)',
  setupOptCaTrust: 'Hosts that need pins and the platform CAs (comma separated; requireCaTrust)',
  setupCodeIntro: 'Put this in the app\'s Application class. The values came from this server; run the wizard again after the certificate or a signing key changes.',
  setupNotes: 'Notes',
  setupNoteIntegrityOff: 'INTEGRITY_VERIFICATION is off on the server: the app sends a token nobody reads. Add the lines from step 1.',
  setupNoteIntegrityDeps: 'For integrityTokenProvider add the com.google.android.play:integrity dependency and prepare a StandardIntegrityTokenProvider once at app start.',
  setupNoteIntegrityDepsSwift: 'For App Attest add the App Attest capability (com.apple.developer.devicecheck.appattest-environment) to the app; the server needs APP_ATTEST_APP_IDS and APP_ATTEST_ROOT_CA_FILE. The simulator has no App Attest: it enrolls without a token.',
  setupNoteGuard: 'Wire your own detection into environmentGuard (a RASP product, RootBeer). PinVault detects nothing itself; a check inside the app can be bypassed, the server\'s integrity verification is what decides.',
  setupNoteNoSigning: 'The server has no signing key: configs stay unsigned. Not fit for production.',
  setupNoteMtls: 'mTLS Config API: on first start the device enrolls before init (end of the code).',
  setupNoteAttestation: 'The server asks for key attestation at enrollment ({0}). Emulators attest with a software root; enroll test devices against a server in warn mode.',
  setupNoteHostIp: 'You gave an IP address: the phone must reach the server at it. The certificate is issued for "{0}"; PinVault checks the pin, not the host name.',
  setupLoadError: 'Could not load the setup data'
});

let setupData = null;
let setupStep = 'server';
let setupOpts = null;
/** `GET /api/v1/server-settings`; null until loaded (or when the server is older). */
let settingsData = null;
/** Unsaved changes in the settings form: key → value (`""` = back to the default). */
let settingsDraft = {};

function defaultSetupOpts(d) {
  const apis = d.configApis || [];
  const first = apis.find(a => a.running && a.mode === 'tls') || apis.find(a => a.running) || apis[0] || null;
  const tls = apis.find(a => a.mode === 'tls') || null;
  return {
    apiId: first ? first.id : '',
    enrollApiId: tls ? tls.id : '',
    // SETUP_PUBLIC_HOST (the sample host sets it from HOST_LAN_IP); else the dashboard's own address.
    host: d.publicHost || location.hostname || 'localhost',
    lang: 'kotlin',
    signed: (d.signingKeys || []).length > 0,
    scope: true,
    recovery: (d.recoveryKeys || []).length > 0,
    clientCa: !!d.clientCaPin,
    recoveryDoor: d.recoveryPort != null && (d.recoveryPins || []).length > 0,
    guard: true,
    integrity: d.integrityMode !== 'off',
    unlocked: false,
    wipe: true,
    offlineDays: '7',
    updateHours: '12',
    caTrust: ''
  };
}

async function renderSetupSection() {
  const content = document.getElementById('content');
  if (!setupData) content.innerHTML = `<div class="loading">${t('loading')}</div>`;
  try {
    const res = await apiFetch('/api/v1/setup');
    if (currentSection !== 'setup') return;
    if (!res.ok) {
      content.innerHTML = `<div class="card"><div class="empty-msg">${t('setupLoadError')} (HTTP ${res.status})</div></div>`;
      return;
    }
    setupData = await res.json();
    await loadServerSettings();
    if (!setupOpts) setupOpts = defaultSetupOpts(setupData);
    drawSetup();
  } catch (e) {
    content.innerHTML = `<div class="card"><div class="empty-msg">${t('setupLoadError')}: ${esc(e.message)}</div></div>`;
  }
}

function setSetupStep(step) {
  setupStep = ['server', 'certs', 'app', 'code'].includes(step) ? step : 'server';
  if (setupStep === 'certs') setupCerts = null;   // fresh facts every time the step is opened
  drawSetup();
}

function setSetupOpt(name, ev) {
  if (!setupOpts || !(name in setupOpts)) return;
  const el = ev.target;
  setupOpts[name] = el.type === 'checkbox' ? el.checked : String(el.value);
  if (name === 'apiId' || name === 'lang') drawSetup();
}

function copySetupText(which) {
  const text = which === 'env' ? setupEnvText() : setupCode();
  navigator.clipboard.writeText(text).then(() => toast(t('copied'), 'success'));
}

function setupEnvText() {
  // Plain text (copied, or shown through esc()), never markup.
  // Only what the Settings card cannot change.
  // The published key set is fixed with a new set made offline, not with an .env line.
  return (setupData.checks || []).filter(c => c.fix && c.id !== 'published_key_set' && !setupFixInPanel(c.fix)).map(c => '# ' + t('setup_' + c.id) + '\n' + c.fix).join('\n\n');
}

function drawSetup() {
  if (currentSection !== 'setup' || !setupData) return;
  const tabs = ['server', 'certs', 'app', 'code'].map(s => {
    const label = t(s === 'server' ? 'setupStepServer' : s === 'certs' ? 'setupStepCerts' : s === 'app' ? 'setupStepApp' : 'setupStepCode');
    return `<button class="tab-btn ${setupStep === s ? 'tab-active' : ''}" data-action="setSetupStep" data-arg0="${s}">${esc(label)}</button>`;
  }).join('');
  const body = setupStep === 'server' ? setupServerStep() : setupStep === 'certs' ? setupCertsStep() : setupStep === 'app' ? setupAppStep() : setupCodeStep();
  document.getElementById('content').innerHTML = `
    <div id="setup-view">
      <div class="section-header">
        <div><div class="section-title-main">${t('setupTitle')}</div><div class="section-sub">${t('setupSub')}</div></div>
        <span class="refresh-icon" data-action="renderSetupSection" title="${t('refresh')}">&#x21bb;</span>
      </div>
      <div class="tab-bar">${tabs}</div>
      ${body}
    </div>`;
}

function setupSelected(yes) { return yes ? 'selected' : ''; }

/** A check's `.env` fix, escaped; a dash when there is none. */
function setupFixBox(fix) {
  return fix ? `<pre class="json-box">${esc(fix)}</pre>` : '<span class="muted">—</span>';
}

function setupEnvCopyButton(text) {
  return text ? `<button class="btn btn-secondary btn-sm" data-action="copySetupText" data-arg0="env">${t('setupCopy')}</button>` : '';
}

function setupEnvBox(text) {
  return text ? `<pre class="json-box">${esc(text)}</pre>` : `<div class="muted">${t('setupNoFix')}</div>`;
}

function setupLevelBadge(level) {
  const cls = level === 'ok' ? 'act-ok' : level === 'fail' ? 'act-bad' : 'act-warn';
  return `<span class="act-badge ${cls}">${esc(t('setupLevel_' + level))}</span>`;
}

function setupServerStep() {
  const checks = setupData.checks || [];
  const ready = checks.filter(c => c.level === 'ok').length;
  const order = { fail: 0, warn: 1, ok: 2 };
  const apiId = setupOpts ? setupOpts.apiId : '';
  const rows = checks.slice().sort((a, b) => order[a.level] - order[b.level]).map(c => `
      <tr data-setup-check="${esc(c.id)}" data-setup-level="${esc(c.level)}">
        <td>${setupLevelBadge(c.level)}</td>
        <td><b>${esc(t('setup_' + c.id))}</b><div class="muted small">${esc(t('setup_' + c.id + '_why'))}</div>${setupHowtoButton('server:' + c.id, c)}</td>
        <td class="mono small">${esc(c.current)}</td>
        <td>${setupFixInPanel(c.fix) ? `<span class="act-badge act-ok">${esc(t('setsFromPanel'))}</span>` : setupFixBox(c.fix)}</td>
      </tr>${setupHowtoRow('server:' + c.id, c, apiId)}`).join('');
  const env = setupEnvText();
  return `
    ${settingsBanners()}
    ${setupOrderCard()}
    <div class="card">
      <div class="card-head"><div class="card-title">${esc(t('setupReady', ready, checks.length))}</div></div>
      <div class="card-hint">${esc(t(settingsData ? 'setupFromPanelHint' : 'setupReadOnly'))}</div>
      <table class="data-table">
        <thead><tr><th></th><th>${t('setupColCheck')}</th><th>${t('setupColNow')}</th><th>${t('setupColFix')}</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    ${settingsCard()}
    ${typeof settingsTransferCard === 'function' ? settingsTransferCard() : ''}
    <div class="card">
      <div class="card-head">
        <div class="card-title">${t('setupAllEnv')}</div>
        ${setupEnvCopyButton(env)}
      </div>
      ${setupEnvBox(env)}
    </div>
    <div class="form-actions"><button class="btn btn-primary" data-action="setSetupStep" data-arg0="certs">${t('setupNext')}</button></div>`;
}

// ── Settings changed from the panel ─────────────────────────────────────────

async function loadServerSettings() {
  try {
    const res = await apiFetch('/api/v1/server-settings', { quiet: true });
    settingsData = res.ok ? await res.json() : null;
  } catch (_) {
    settingsData = null;
  }
}

function settingsByKey(key) {
  return settingsData ? (settingsData.settings || []).find(s => s.key === key) || null : null;
}

/** The `KEY=` names in a check's fix, when every one of them can be set in the form below. */
function setupFixInPanel(fix) {
  if (!settingsData || !fix) return false;
  const keys = (String(fix).match(/^\s*([A-Z][A-Z0-9_]*)=/gm) || []).map(l => l.trim().replace(/=.*/, ''));
  return keys.length > 0 && keys.every(k => { const s = settingsByKey(k); return s && !s.locked; });
}

/** A value as the form shows it: a choice's label, "On"/"Off", or the value itself. */
function settingLabel(s, value) {
  if (value == null || value === '') return t('setsUnset');
  if (s.kind === 'bool') return value === 'true' ? t('setsChoice_on') : t('setsChoice_off');
  if (s.kind === 'choice') return t('setsChoice_' + value);
  return String(value);
}

function settingsBanners() {
  if (!settingsData) return '';
  const out = [];
  const r = settingsData.rejected;
  if (r) {
    out.push(`<div class="card" style="border-left:4px solid #ef4444">
      <div>${esc(t('setsRejected', r.reason || '?'))}</div>
      <div class="form-actions"><button class="btn btn-secondary btn-sm" data-action="dismissSettingsRejected">${t('setsDismiss')}</button></div>
    </div>`);
  }
  if (settingsData.pendingRestart) {
    const action = settingsData.restartSupervised
      ? `<button class="btn btn-primary btn-sm" data-action="restartServer">${t('setsRestart')}</button>`
      : `<span class="muted">${esc(t('setsNoSupervisor'))}</span>`;
    out.push(`<div class="card" id="settings-pending" style="border-left:4px solid #f59e0b">
      <div>${esc(t('setsPending'))}</div>
      <div class="form-actions">${action}</div>
    </div>`);
  }
  return out.join('');
}

/** The control for one setting: its draft, else what is saved, else what runs. */
function settingControl(s) {
  const current = s.key in settingsDraft ? settingsDraft[s.key] : (s.saved != null ? s.saved : (s.locked ? s.running : ''));
  const value = current == null ? '' : String(current);
  const disabled = s.locked ? 'disabled' : '';
  const attrs = `data-action-change="setServerSetting" data-arg0="${esc(s.key)}" data-event="1" ${disabled}`;
  const defaultLabel = s.default === '' ? t('setsDefaultEmpty') : t('setsDefault', settingLabel(s, s.default));
  if (s.kind === 'choice' || s.kind === 'bool') {
    const choices = s.kind === 'bool' ? ['true', 'false'] : (s.choices || []);
    const options = [`<option value="" ${value === '' ? 'selected' : ''}>${esc(defaultLabel)}</option>`]
      .concat(choices.map(c => `<option value="${esc(c)}" ${value === c ? 'selected' : ''}>${esc(settingLabel(s, c))}</option>`));
    return `<select class="form-input" ${attrs}>${options.join('')}</select>`;
  }
  const type = s.kind === 'number' ? 'number' : 'text';
  const range = s.kind === 'number' ? `min="${esc(s.min)}" max="${esc(s.max)}"` : '';
  return `<input class="form-input" type="${type}" ${range} value="${esc(value)}" placeholder="${esc(defaultLabel)}" ${attrs}/>`;
}

function settingState(s) {
  if (s.locked) return `${esc(t('setsNow', settingLabel(s, s.running)))} · ${esc(t('setsLocked'))}`;
  const now = esc(t('setsNow', settingLabel(s, s.running)));
  return s.pending ? `${now} · <b>${esc(t('setsNext', settingLabel(s, s.saved)))}</b>` : now;
}

function settingsCard() {
  if (!settingsData) return '';
  const groups = [];
  (settingsData.settings || []).forEach(s => {
    let g = groups.find(x => x.id === s.group);
    if (!g) { g = { id: s.group, items: [] }; groups.push(g); }
    g.items.push(s);
  });
  const body = groups.map(g => `
      <div class="card-title" style="margin:18px 0 6px">${esc(t('setsGroup_' + g.id))}</div>
      ${g.items.map(s => `
        <div class="form-group" id="setting-${esc(s.key)}">
          <label class="form-label">${esc(t('sets_' + s.key))}</label>
          ${settingControl(s)}
          <div class="form-hint">${esc(t('sets_' + s.key + '_why'))}</div>
          <div class="form-hint small">${settingState(s)}</div>
        </div>`).join('')}`).join('');
  return `
    <div class="card" id="settings-card">
      <div class="card-head"><div class="card-title">${t('setsTitle')}</div></div>
      <div class="card-hint">${esc(t('setsHint'))}</div>
      ${body}
      <div class="form-actions"><button class="btn btn-primary" data-action="saveServerSettings">${t('setsSave')}</button></div>
    </div>`;
}

function setServerSetting(key, ev) {
  settingsDraft[key] = String(ev.target.value).trim();
}

async function saveServerSettings() {
  const values = {};
  Object.entries(settingsDraft).forEach(([key, value]) => {
    const s = settingsByKey(key);
    if (!s || s.locked) return;
    const before = s.saved != null ? String(s.saved) : '';
    if (value !== before) values[key] = value;
  });
  if (!Object.keys(values).length) { toast(t('setsNoChange'), 'info'); return; }
  const res = await apiFetch('/api/v1/server-settings', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values })
  });
  if (res.status === 202) { settingsDraft = {}; return; }   // waits for a second admin (shown by apiFetch)
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    toast(t('setsNotSaved', ((body && body.details) || [res.status]).join(' · ')), 'error', 10000);
    return;
  }
  settingsData = body;
  settingsDraft = {};
  toast(t('setsSaved'), 'success');
  drawSetup();
}

async function restartServer() {
  if (!confirm(t('setsRestartConfirm'))) return;
  const res = await apiFetch('/api/v1/server-settings/restart', { method: 'POST' });
  if (res.status !== 202) {
    const body = await res.json().catch(() => null);
    toast(t('setsNotSaved', ((body && body.details) || [res.status]).join(' · ')), 'error', 8000);
    return;
  }
  toast(t('setsRestarting'), 'info', 6000);
  // Wait for the old process to go, then for the new one to answer.
  await new Promise(r => setTimeout(r, 2500));
  for (let i = 0; i < 60; i++) {
    try {
      const probe = await fetch('/api/v1/server-settings', { headers: { 'X-API-Key': getApiKey(), 'X-PinVault-Admin': '1' } });
      if (probe.ok) {
        settingsData = await probe.json();
        toast(t('setsRestarted'), 'success');
        renderSetupSection();
        return;
      }
    } catch (_) { /* still down */ }
    await new Promise(r => setTimeout(r, 1500));
  }
  toast(t('setsRestartSlow'), 'warning', 10000);
}

async function dismissSettingsRejected() {
  const res = await apiFetch('/api/v1/server-settings/rejected', { method: 'DELETE' });
  if (res.ok) { settingsData = await res.json(); drawSetup(); }
}

function setupCheckbox(name, label, disabled) {
  return `<label class="form-hint" style="display:flex;gap:8px;align-items:flex-start;margin:6px 0;font-size:13px;color:#cbd5e1">
      <input type="checkbox" ${setupOpts[name] ? 'checked' : ''} ${disabled ? 'disabled' : ''}
             data-action-change="setSetupOpt" data-arg0="${name}" data-event="1"/> <span>${esc(label)}</span></label>`;
}

function setupInput(name, label, hint, type) {
  return `<div class="form-group">
      <label class="form-label">${esc(label)}</label>
      <input class="form-input" type="${type || 'text'}" value="${esc(setupOpts[name])}"
             data-action-change="setSetupOpt" data-arg0="${name}" data-event="1"/>
      ${hint ? `<div class="form-hint">${esc(hint)}</div>` : ''}
    </div>`;
}

/** The port phones reach a listener at: SETUP_PUBLIC_PORTS (a Docker mapping, a proxy), else its own. */
function setupPort(a) {
  return (a && (a.publicPort || a.port)) || 443;
}

function setupRecoveryPort(d) {
  return d.recoveryPublicPort || d.recoveryPort;
}

function setupSelectedApi() {
  return (setupData.configApis || []).find(a => a.id === setupOpts.apiId) || null;
}

function setupAppStep() {
  const apis = setupData.configApis || [];
  const apiOptions = apis.map(a => `<option value="${esc(a.id)}" ${setupSelected(a.id === setupOpts.apiId)}>${esc(a.id)} · ${esc(a.mode.toUpperCase())} · :${esc(setupPort(a))}${a.running ? '' : ' · ' + esc(t('setupStopped'))}</option>`).join('');
  const api = setupSelectedApi();
  const mtls = api && api.mode === 'mtls';
  const tlsApis = apis.filter(a => a.mode === 'tls');
  const enrollOptions = tlsApis.map(a => `<option value="${esc(a.id)}" ${setupSelected(a.id === setupOpts.enrollApiId)}>${esc(a.id)} · :${esc(setupPort(a))}</option>`).join('');
  const d = setupData;
  return `
    <div class="card">
      <div class="card-hint">${esc(t('setupAppIntro'))}</div>
      <div class="form-group">
        <label class="form-label">${t('setupApi')}</label>
        <select class="form-input" data-action-change="setSetupOpt" data-arg0="apiId" data-event="1">${apiOptions}</select>
      </div>
      ${setupInput('host', t('setupHost'), t('setupHostHint'))}
      ${mtls ? `<div class="form-group">
        <label class="form-label">${t('setupEnrollApi')}</label>
        <select class="form-input" data-action-change="setSetupOpt" data-arg0="enrollApiId" data-event="1">${enrollOptions}</select>
        <div class="form-hint">${esc(t('setupEnrollApiHint'))}</div>
      </div>` : ''}
      <div class="form-group">
        <label class="form-label">${t('setupLang')}</label>
        <select class="form-input" data-action-change="setSetupOpt" data-arg0="lang" data-event="1">
          <option value="kotlin" ${setupOpts.lang === 'kotlin' ? 'selected' : ''}>Kotlin</option>
          <option value="java" ${setupOpts.lang === 'java' ? 'selected' : ''}>Java</option>
          <option value="swift" ${setupOpts.lang === 'swift' ? 'selected' : ''}>Swift (iOS)</option>
        </select>
      </div>
    </div>
    <div class="card">
      ${setupCheckbox('signed', t('setupOptSigned'), !(d.signingKeys || []).length)}
      ${setupCheckbox('scope', t('setupOptScope'))}
      ${setupCheckbox('recovery', t('setupOptRecovery'), !(d.recoveryKeys || []).length)}
      ${setupCheckbox('clientCa', t('setupOptClientCa'), !d.clientCaPin)}
      ${mtls ? setupCheckbox('recoveryDoor', t('setupOptRecoveryDoor'), d.recoveryPort == null) : ''}
      ${setupCheckbox('guard', t('setupOptGuard'))}
      ${setupCheckbox('integrity', t('setupOptIntegrity'))}
      ${setupCheckbox('unlocked', t('setupOptUnlocked'))}
      ${setupCheckbox('wipe', t('setupOptWipe'))}
      ${setupInput('offlineDays', t('setupOptOffline'), '', 'number')}
      ${setupInput('updateHours', t('setupOptUpdate'), '', 'number')}
      ${setupInput('caTrust', t('setupOptCaTrust'), '')}
    </div>
    <div class="form-actions">
      <button class="btn btn-secondary" data-action="setSetupStep" data-arg0="certs">${t('setupBack')}</button>
      <button class="btn btn-primary" data-action="setSetupStep" data-arg0="code">${t('setupNext')}</button>
    </div>`;
}

function setupCodeStep() {
  const code = setupCode();
  const notes = setupNotes().map(n => `<li>${esc(n)}</li>`).join('');
  return `
    <div class="card">
      <div class="card-head">
        <div class="card-title" lang="en">${({ java: 'Java', swift: 'Swift (iOS)' })[setupOpts.lang] || 'Kotlin'}</div>
        <button class="btn btn-primary btn-sm" data-action="copySetupText" data-arg0="code">${t('setupCopy')}</button>
      </div>
      <div class="card-hint">${esc(t('setupCodeIntro'))}</div>
      <pre class="json-box" style="max-height:none;white-space:pre;overflow-x:auto">${esc(code)}</pre>
    </div>
    ${notes ? `<div class="notice notice-info"><b>${t('setupNotes')}</b><ul class="notice-list">${notes}</ul></div>` : ''}
    ${setupNextStepsCard()}
    <div class="form-actions"><button class="btn btn-secondary" data-action="setSetupStep" data-arg0="app">${t('setupBack')}</button></div>`;
}

function setupNotes() {
  const d = setupData, o = setupOpts, api = setupSelectedApi();
  const notes = [];
  if (!(d.signingKeys || []).length) notes.push(t('setupNoteNoSigning'));
  if (api && api.mode === 'mtls') notes.push(t('setupNoteMtls'));
  if (o.guard) notes.push(t('setupNoteGuard'));
  if (o.integrity) {
    notes.push(t(o.lang === 'swift' ? 'setupNoteIntegrityDepsSwift' : 'setupNoteIntegrityDeps'));
    if (d.integrityMode === 'off') notes.push(t('setupNoteIntegrityOff'));
  }
  if (d.attestationMode && d.attestationMode !== 'off') notes.push(t('setupNoteAttestation', d.attestationMode));
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(o.host || '')) notes.push(t('setupNoteHostIp', d.bootstrapHost || 'localhost'));
  return notes;
}

/** Characters that may go into a generated string literal as they are. */
function setupLiteral(s) {
  return '"' + String(s == null ? '' : s).replace(/[^A-Za-z0-9+/=._:\-*]/g, '') + '"';
}

function setupHostOnly(raw) {
  return String(raw || '').trim().replace(/^https?:\/\//, '').replace(/[/:].*$/, '').replace(/[^A-Za-z0-9.\-]/g, '') || 'localhost';
}

/**
 * The app's configuration, Kotlin, Java or Swift. Every value comes from this
 * server's public data or the wizard's own choices; literals are reduced to
 * the characters a host, a port, an id or a Base64 key can have.
 */
function setupCode() {
  if (setupOpts.lang === 'swift') return setupCodeSwift();
  const d = setupData, o = setupOpts;
  const api = setupSelectedApi() || { id: 'default-tls', port: 443, mode: 'tls' };
  const host = setupHostOnly(o.host);
  const url = `https://${host}:${setupPort(api)}/`;
  const mtls = api.mode === 'mtls';
  const enrollApi = mtls ? (d.configApis || []).find(a => a.id === o.enrollApiId) : null;
  const door = mtls && o.recoveryDoor && d.recoveryPort != null && (d.recoveryPins || []).length > 0;
  const keys = o.signed ? (d.signingKeys || []) : [];
  const recovery = o.recovery ? (d.recoveryKeys || []) : [];
  const caTrust = String(o.caTrust || '').split(',').map(s => s.trim()).filter(Boolean);
  const offline = parseInt(o.offlineDays, 10);
  const hours = parseInt(o.updateHours, 10);
  const java = o.lang === 'java';
  const L = setupLiteral;
  const pins = (list) => list.map(L).join(', ');

  const blockLines = [];
  const bootstrap = [{ host, pins: d.bootstrapPins || [], note: 'Config API certificate' }];
  if (door) bootstrap.push({ host: `${host}:${setupRecoveryPort(d)}`, pins: d.recoveryPins, note: 'recovery door (server CA)' });
  if (java) {
    const hp = bootstrap.map((b, i) => `                new HostPin(${L(b.host)}, Arrays.asList(${pins(b.pins)}), 0, false, false, null)${i < bootstrap.length - 1 ? ',' : ''}   // ${b.note}`);
    blockLines.push(`            block.bootstrapPins(Arrays.asList(\n${hp.join('\n')}\n            ));`);
    if (keys.length) blockLines.push(`            block.signaturePublicKeys(${pins(keys)});`);
    else blockLines.push(`            block.allowUnsigned();   // the server has no signing key: not for production`);
    if (keys.length && d.requiredSignatures > 1) blockLines.push(`            block.requiredSignatures(${d.requiredSignatures});`);
    if (recovery.length) blockLines.push(`            block.recoveryPublicKeys(${pins(recovery)});`);
    if (o.scope) blockLines.push(`            block.serverScope(${L(api.id)});`);
    if (o.clientCa && d.clientCaPin) blockLines.push(`            block.clientCaPins(${L(d.clientCaPin)});`);
    if (enrollApi) blockLines.push(`            block.enrollmentUrl(${L(`https://${host}:${setupPort(enrollApi)}/`)});`);
    if (door) blockLines.push(`            block.renewalUrl(${L(`https://${host}:${setupRecoveryPort(d)}/`)});`);
    blockLines.push('            return Unit.INSTANCE;');
  } else {
    const hp = bootstrap.map((b, i) => `            HostPin(${L(b.host)}, listOf(${pins(b.pins)}))${i < bootstrap.length - 1 ? ',' : ''}   // ${b.note}`);
    blockLines.push(`        bootstrapPins(listOf(\n${hp.join('\n')}\n        ))`);
    if (keys.length) blockLines.push(`        signaturePublicKeys(${pins(keys)})`);
    else blockLines.push(`        allowUnsigned()   // the server has no signing key: not for production`);
    if (keys.length && d.requiredSignatures > 1) blockLines.push(`        requiredSignatures(${d.requiredSignatures})`);
    if (recovery.length) blockLines.push(`        recoveryPublicKeys(${pins(recovery)})`);
    if (o.scope) blockLines.push(`        serverScope(${L(api.id)})`);
    if (o.clientCa && d.clientCaPin) blockLines.push(`        clientCaPins(${L(d.clientCaPin)})`);
    if (enrollApi) blockLines.push(`        enrollmentUrl(${L(`https://${host}:${setupPort(enrollApi)}/`)})`);
    if (door) blockLines.push(`        renewalUrl(${L(`https://${host}:${setupRecoveryPort(d)}/`)})`);
  }

  const chain = [];
  const dot = java ? '        ' : '    ';
  if (caTrust.length) chain.push(`${dot}.requireCaTrust(${caTrust.map(L).join(', ')})`);
  if (offline > 0) chain.push(`${dot}.vaultFileMaxOfflineAge(${offline}${java ? 'L' : ''}, TimeUnit.DAYS)`);
  if (o.wipe) chain.push(`${dot}.wipeVaultFilesOnRevocation()`);
  if (o.unlocked) chain.push(`${dot}.requireUnlockedDevice()`);
  if (hours > 0) chain.push(`${dot}.updateIntervalHours(${hours}${java ? 'L' : ''})`);
  if (o.guard) {
    chain.push(java
      ? `${dot}// Your root / hooking detection (RASP, RootBeer). INIT stays allowed so pinned traffic keeps working.\n` +
        `${dot}.environmentGuard(operation -> operation == GuardedOperation.INIT || !DeviceShield.isCompromised())`
      : `${dot}// Your root / hooking detection (RASP, RootBeer). INIT stays allowed so pinned traffic keeps working.\n` +
        `${dot}.environmentGuard { operation -> operation == GuardedOperation.INIT || !DeviceShield.isCompromised() }`);
  }
  if (o.integrity) {
    chain.push(java
      ? `${dot}// Play Integrity, bound to the request; the server verifies it (INTEGRITY_VERIFICATION).\n` +
        `${dot}.integrityTokenProvider(requestHash -> {\n` +
        `${dot}    try {\n` +
        `${dot}        return Tasks.await(integrityProvider.request(StandardIntegrityTokenRequest.builder()\n` +
        `${dot}                .setRequestHash(requestHash).build()), 10, TimeUnit.SECONDS).token();\n` +
        `${dot}    } catch (Exception e) {\n` +
        `${dot}        return null;   // enrolls without; a server that enforces refuses\n` +
        `${dot}    }\n` +
        `${dot}})`
      : `${dot}// Play Integrity, bound to the request; the server verifies it (INTEGRITY_VERIFICATION).\n` +
        `${dot}.integrityTokenProvider { requestHash ->\n` +
        `${dot}    Tasks.await(\n` +
        `${dot}        integrityProvider.request(StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build()),\n` +
        `${dot}        10, TimeUnit.SECONDS\n` +
        `${dot}    ).token()\n` +
        `${dot}}`);
  }

  const date = new Date().toISOString().slice(0, 10);
  const header = `// PinVault configuration — setup wizard, ${date}, Config API "${api.id}" (${api.mode}).`;
  const importsKt = ['io.github.umutcansu.pinvault.PinVault', 'io.github.umutcansu.pinvault.model.*', 'java.util.concurrent.TimeUnit']
    .concat(o.integrity ? ['com.google.android.gms.tasks.Tasks', 'com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest'] : []);

  if (java) {
    const imports = importsKt.map(i => `import ${i};`).concat(['import java.util.Arrays;', 'import kotlin.Unit;']).join('\n');
    const enroll = mtls ? `\n\n// First start: enroll before init (an mTLS Config API needs the certificate).\n` +
      `// PinVault.enrollForResult(context, config, token) is a suspend function: call it from a small\n` +
      `// Kotlin helper (a coroutine) when PinVault.INSTANCE.isEnrolledWithConfig(context, config) is false,\n` +
      `// then init. README → "mTLS Enrollment".\n` : '\n';
    return `${header}\n${imports}\n\n` +
      `PinVaultConfig config = new PinVaultConfig.Builder()\n` +
      `        .configApi(${L(api.id)}, ${L(url)}, block -> {\n${blockLines.join('\n')}\n        })\n` +
      (chain.length ? chain.join('\n') + '\n' : '') +
      `        .build();\n` + enroll +
      `\nPinVault.INSTANCE.init(context, config, result -> {\n` +
      `    if (result instanceof InitResult.Ready) { /* pinned client: PinVault.INSTANCE.getClient() */ }\n` +
      `    return Unit.INSTANCE;\n` +
      `});\n`;
  }
  const imports = importsKt.map(i => `import ${i}`).join('\n');
  const enroll = mtls ? `\n// First start: enroll before init (an mTLS Config API needs the certificate).\n` +
    `if (!PinVault.isEnrolled(context, config)) {\n` +
    `    PinVault.enrollForResult(context, config, enrollmentToken)   // or autoEnrollForResult(context, config)\n` +
    `}\n` : '';
  return `${header}\n${imports}\n\n` +
    `val config = PinVaultConfig.Builder()\n` +
    `    .configApi(${L(api.id)}, ${L(url)}) {\n${blockLines.join('\n')}\n    }\n` +
    (chain.length ? chain.join('\n') + '\n' : '') +
    `    .build()\n` + enroll +
    `\nval result = PinVault.init(context, config)   // InitResult.Ready → PinVault.getClient()\n`;
}

/** [setupCode] for the iOS library (pinvault-ios, Swift package `PinVault`). */
function setupCodeSwift() {
  const d = setupData, o = setupOpts;
  const api = setupSelectedApi() || { id: 'default-tls', port: 443, mode: 'tls' };
  const host = setupHostOnly(o.host);
  const url = `https://${host}:${setupPort(api)}/`;
  const mtls = api.mode === 'mtls';
  const enrollApi = mtls ? (d.configApis || []).find(a => a.id === o.enrollApiId) : null;
  const door = mtls && o.recoveryDoor && d.recoveryPort != null && (d.recoveryPins || []).length > 0;
  const keys = o.signed ? (d.signingKeys || []) : [];
  const recovery = o.recovery ? (d.recoveryKeys || []) : [];
  const caTrust = String(o.caTrust || '').split(',').map(s => s.trim()).filter(Boolean);
  const offline = parseInt(o.offlineDays, 10);
  const hours = parseInt(o.updateHours, 10);
  const L = setupLiteral;
  const pins = (list) => list.map(L).join(', ');

  const bootstrap = [{ host, pins: d.bootstrapPins || [], note: 'Config API certificate' }];
  if (door) bootstrap.push({ host: `${host}:${setupRecoveryPort(d)}`, pins: d.recoveryPins, note: 'recovery door (server CA)' });
  const hp = bootstrap.map((b, i) => `            HostPin(hostname: ${L(b.host)}, sha256: [${pins(b.pins)}])${i < bootstrap.length - 1 ? ',' : ''}   // ${b.note}`);
  const blockLines = [`        block.bootstrapPins([\n${hp.join('\n')}\n        ])`];
  if (keys.length) blockLines.push(`        block.signaturePublicKeys(${pins(keys)})`);
  else blockLines.push(`        block.allowUnsigned()   // the server has no signing key: not for production`);
  if (keys.length && d.requiredSignatures > 1) blockLines.push(`        block.requiredSignatures(${d.requiredSignatures})`);
  if (recovery.length) blockLines.push(`        block.recoveryPublicKeys(${pins(recovery)})`);
  if (o.scope) blockLines.push(`        block.serverScope(${L(api.id)})`);
  if (o.clientCa && d.clientCaPin) blockLines.push(`        block.clientCaPins(${L(d.clientCaPin)})`);
  if (enrollApi) blockLines.push(`        block.enrollmentUrl(${L(`https://${host}:${setupPort(enrollApi)}/`)})`);
  if (door) blockLines.push(`        block.renewalUrl(${L(`https://${host}:${setupRecoveryPort(d)}/`)})`);

  const chain = [];
  const dot = '    ';
  if (caTrust.length) chain.push(`${dot}.requireCaTrust(${caTrust.map(L).join(', ')})`);
  if (offline > 0) chain.push(`${dot}.vaultFileMaxOfflineAge(${offline}, .days)`);
  if (o.wipe) chain.push(`${dot}.wipeVaultFilesOnRevocation()`);
  if (o.unlocked) chain.push(`${dot}.requireUnlockedDevice()`);
  if (hours > 0) chain.push(`${dot}.updateIntervalHours(${hours})`);
  if (o.guard) {
    chain.push(`${dot}// Your jailbreak / hooking detection (RASP). .start stays allowed so pinned traffic keeps working.\n` +
      `${dot}.environmentGuard { operation in operation == .start || !DeviceShield.isCompromised() }`);
  }
  if (o.integrity) {
    chain.push(`${dot}// App Attest, bound to the request; the server verifies it (INTEGRITY_VERIFICATION, APP_ATTEST_APP_IDS).\n` +
      `${dot}.integrityTokenProvider(AppAttestIntegrityTokenProvider())`);
  }

  const date = new Date().toISOString().slice(0, 10);
  const header = `// PinVault configuration — setup wizard, ${date}, Config API "${api.id}" (${api.mode}).\n` +
    `// Swift package: the PinVault repository (Package.swift at its root), product "PinVault".`;
  const enroll = mtls ? `\n// First start: enroll before start (an mTLS Config API needs the certificate).\n` +
    `if !PinVault.shared.isEnrolled(config: config) {\n` +
    `    _ = await PinVault.shared.enrollForResult(config: config, token: enrollmentToken)   // or autoEnrollForResult(config:)\n` +
    `}\n` : '';
  return `${header}\nimport PinVault\n\n` +
    `let config = try PinVaultConfig.Builder()\n` +
    `    .configApi(${L(api.id)}, url: ${L(url)}) { block in\n${blockLines.join('\n')}\n    }\n` +
    (chain.length ? chain.join('\n') + '\n' : '') +
    `    .build()\n` + enroll +
    `\n// At launch (application(_:didFinishLaunchingWithOptions:) or App.init): PinVault.shared.registerBackgroundTask()\n` +
    `let result = await PinVault.shared.start(config: config)   // .ready → PinVault.shared.session()\n`;
}

// ── Step 2: Certificates ───────────────────────────────────────────────────
// Every certificate and expiry the operator has to decide on before
// production, in one place: the Config API's own certificate (the apps'
// bootstrap pins), the mTLS side (client CA, device certificate lifetime,
// recovery door), the pinned hosts and the vault files with an expiry. Facts
// come from GET /api/v1/setup/certificates; each row links to the panel
// page where the change is made.

Object.assign(i18n.tr, {
  setupStepCerts: '2 · Sertifikalar',
  chainScanTitle: 'Zincir kontrolü (bu sunucudan görülen)',
  chainScanHint: 'Pinlenen her host\'a bir kez bağlanır ve kayıtlı pin\'leri sunduğu zincirle cihazın kuralına göre karşılaştırır. Kendiliğinden çalışmaz, yalnız düğmeye basınca çalışır. Bir CDN başka bir yerde başka zincir sunabilir; sonuç bu sunucunun gördüğüdür.',
  chainScanRun: 'Hepsini şimdi kontrol et', chainScanRunning: 'Kontrol ediliyor…',
  chainScanBootstrapLabel: 'Uygulamaların Config API\'ye bağlandığı adres (isteğe bağlı)',
  chainScanBootstrapHint: 'Verilirse uygulamalara gömülü pin\'ler de bu adresteki zincirle karşılaştırılır. Örn: https://config.example.com',
  chainScanNever: 'Henüz kontrol edilmedi.',
  chainScanStale: 'Son kontrolden sonra pin\'ler değişti; sonuç eski olabilir.',
  chainScanAt: 'Son kontrol: {0}',
  chainScanSummary: '{0} host · {1} eşleşiyor · {2} eşleşmiyor · {3} kontrol edilemedi',
  chainScanIncomplete: 'Süre doldu; bazı host\'lar kontrol edilmedi.',
  chainScanState_matched: 'Eşleşiyor', chainScanState_not_matching: 'Eşleşmiyor: cihazlar bu host\'a bağlanamaz',
  chainScanState_unreachable: 'Ulaşılamadı', chainScanState_refused: 'Bu sunucunun o adrese bağlanmasına izin yok',
  chainScanState_wildcard: 'Joker host: LIVE_CHECK_HOST_MAP ile bağlanılacak bir adres verin', chainScanState_not_scanned: 'Süre doldu, kontrol edilmedi',
  chainScanBy_leaf: 'Sitenin kendi sertifikasının pin\'iyle eşleşti.', chainScanBy_issuer: 'Otoritenin pin\'iyle eşleşti.',
  chainScanNotServed: 'Zincirde görülmeyen {0} pin var. Bu sizin elinizde tuttuğunuz bir yedek anahtar değilse, host bir sonraki yenilemede kopabilir.',
  chainScanBootstrapRow: 'Config API (uygulamalara gömülü pin\'ler)',
  chainScanBusy_scan_running: 'Bir kontrol zaten çalışıyor.', chainScanBusy_scan_cooldown: 'Az önce kontrol edildi; birkaç saniye sonra tekrar deneyin.',
  setupCertsIntro: 'Üretime geçmeden karar verilecek sertifikalar bir arada. Her satırın yanındaki düğme ilgili sayfaya götürür; sihirbazın kendisi sertifika değiştirmez.',
  setupCertsConfigApi: 'Config API\'nin kendi sertifikası (uygulamadaki ilk pin\'ler)',
  setupCertsConfigApiHint: 'Uygulama bu sertifikanın iki pin\'ini içine gömer. Sunucunun kendi ürettiği (self-signed) sertifika pin\'li olduğu için üretimde de geçerlidir; kendi sertifikanızı yüklemek de mümkündür. Sertifika değişirse uygulama güncellemesi gerekir, yedek anahtara geçiş gerekmez.',
  setupCertsMtls: 'mTLS: cihaz sertifikaları',
  setupCertsMtlsHint: 'Cihazlar sertifikalarını bu sunucunun client CA\'sından alır ve süresi dolmadan kendileri yeniler. Client CA\'nın pin\'i uygulama koduna clientCaPins olarak girer (Kod adımı).',
  setupCertsHosts: 'Pinlenen host\'lar',
  setupCertsHostsHint: 'Her host için pin\'lerin nereden geldiği, sertifikanın süresi ve yedek pin\'in kime ait olduğu. URL\'den alınan bir host\'un yedek pin\'i çoğu zaman sertifikayı veren CA\'nın pin\'idir.',
  setupCertsVault: 'Vault dosyalarının süreleri',
  setupCertsVaultHint: 'Süre girilen vault dosyaları. Süre bir hatırlatmadır; dosya cihazlara yine verilir.',
  setupCertsNoHosts: 'Henüz pinlenen host yok.', setupCertsNoVault: 'Süre girilen vault dosyası yok.',
  setupCertsMtlsOff: 'mTLS Config API yok; bu bölüm yalnızca mTLS dinleyici açılınca anlamlıdır.',
  setupCertsLoadError: 'Sertifika bilgisi alınamadı',
  setupCertsOpen: 'Aç', setupCertsOpenBootstrap: 'Bootstrap sekmesi', setupCertsOpenMtls: 'mTLS sekmesi', setupCertsOpenHost: 'Host sayfası', setupCertsOpenVault: 'Vault sekmesi',
  setupCertsColWhat: 'Ne', setupCertsColNow: 'Şu an', setupCertsColKey: 'Anahtar', setupCertsColGo: 'Nerede değişir',
  setupCertsKeyKind: 'Anahtar türü', setupCertsBackupKind: 'saklanan yedek anahtar', setupCertsServerCaKind: 'kurtarma kapısının CA\'sı',
  setupCertsSubject: 'Sertifika', setupCertsNames: 'Adlar (SAN)', setupCertsPins: 'Pin\'ler', setupCertsListeners: 'Dinleyiciler',
  setupCertsClientCaPin: 'Client CA pin\'i (clientCaPins)', setupCertsDevices: 'Kayıtlı cihaz', setupCertsSource: 'Kaynak', setupCertsScope: 'Config API',
  setupCertsSource_generated: 'sunucu üretti', setupCertsSource_uploaded: 'yüklendi', setupCertsSource_fetched: 'URL\'den alındı', setupCertsSource_manual: 'elle girildi',
  setupc_config_api_cert: 'Sertifika süresi', setupc_config_api_cert_why: 'Süresi dolan Config API sertifikasını telefonlar reddeder. Sunucu bitmesine 30 gün kala aynı anahtarla kendisi uzatır (pin\'ler değişmez); bu satır yalnızca bunu yapamazsa ya da kapatıldıysa (CONFIG_API_CERT_AUTO_RENEW=false) önemlidir.',
  setupc_config_api_cert_source: 'Sertifikanın kaynağı', setupc_config_api_cert_source_why: 'Self-signed de olsa pin\'li olduğu için güvenlidir. Kendi sertifikanız varsa Bootstrap sekmesinden yükleyin.',
  setupc_config_api_backup_key: 'Yedek anahtar', setupc_config_api_backup_key_why: 'Yedek anahtar varsa anahtar çalındığında uygulama güncellemesi olmadan yedeğe geçilir. Yoksa sertifikayı bir kez yeniden üretin (uygulama güncellemesi ister).',
  setupc_config_api_cert_name: 'Telefonların bağlandığı ad sertifikada', setupc_config_api_cert_name_why: 'PinVault pin\'i doğrular, ama uygulamanın kendi ad denetimi (OkHttp) adı sertifikada arar. EXTRA_CERT_SANS ile adı ekleyip "Süresini Uzat (aynı anahtar)" deyin (pin\'ler değişmez) ya da adı taşıyan sertifikayı yükleyin.',
  setupc_client_ca: 'Client CA süresi', setupc_client_ca_why: 'Cihaz sertifikalarını imzalayan CA. Süresi dolunca hiçbir cihaz yenilenemez; CA değişimi bütün cihazların yeniden kaydı demektir.',
  setupc_client_cert_ttl: 'Cihaz sertifikası ömrü', setupc_client_cert_ttl_why: 'Kısa ömür çalınan bir sertifikanın işe yarama süresini kısaltır; cihaz süresinin üçte biri kalınca kendisi yeniler.',
  setupc_enrollment_mode: 'Kayıt modu', setupc_enrollment_mode_why: 'Açık mod her telefonu kabul eder; üretimde token ya da kayıt kodu kullanın.',
  setupc_p12_enrollment: 'Sunucu üretimli anahtar (P12)', setupc_p12_enrollment_why: 'Özel anahtar sunucudan telefona taşınır. Eski uygulamalar yoksa kapatın.',
  setupc_recovery_door: 'Kurtarma kapısı', setupc_recovery_door_why: 'Süresi dolmuş sertifikalı cihazlar yeni sertifikayı buradan alır. Kapalıysa süresi geçen her cihaz yeni token ister.',
  setupc_server_ca: 'Sunucu CA süresi', setupc_server_ca_why: 'Kurtarma kapısının sertifikasını imzalar; uygulama bu CA\'yı pin\'ler.',
  setupc_enrolled_devices: 'Kayıtlı cihaz', setupc_enrolled_devices_why: 'Aktif sertifikası olan cihaz sayısı.',
  setupc_host_cert: 'Sertifika süresi', setupc_host_cert_why: 'Süresi dolan sertifikayı telefon reddeder; config yenilemek süreyi uzatmaz.',
  setupc_host_backup_pin: 'Yedek pin', setupc_host_backup_pin_why: 'İkinci pin kimin anahtarı? Sunucunun sakladığı yedek anahtarsa anahtar kaybında tek tıkla geçilir; CA pin\'iyse o CA\'nın verdiği her sertifika kabul edilir.',
  setupc_host_served_here: 'Bu sunucunun sunduğu host', setupc_host_served_here_why: 'Test için kurulan hedef (mock). Üretimde gerçek sunucunun pin\'leri girilmeli.',
  setupc_host_client_cert: 'Host istemci sertifikası', setupc_host_client_cert_why: 'Bu host için cihazlara verilen ortak istemci sertifikasının süresi.',
  setupc_vault_file: 'Dosya süresi', setupc_vault_file_why: 'Süre dolmadan dosyanın yenisini yükleyin.'
});

Object.assign(i18n.en, {
  chainScanTitle: 'Chain check (as seen from this server)',
  chainScanHint: 'Connects to every pinned host once and compares its stored pins with the chain it serves, by the device\'s rule. It never runs by itself, only when you press the button. A CDN may serve another chain elsewhere; this is what this server sees.',
  chainScanRun: 'Check every host now', chainScanRunning: 'Checking…',
  chainScanBootstrapLabel: 'The address apps reach the Config API at (optional)',
  chainScanBootstrapHint: 'When given, the pins compiled into apps are compared with the chain at this address too. E.g. https://config.example.com',
  chainScanNever: 'Not checked yet.',
  chainScanStale: 'Pins changed since the last check; the result may be out of date.',
  chainScanAt: 'Last check: {0}',
  chainScanSummary: '{0} hosts · {1} matching · {2} not matching · {3} not checked',
  chainScanIncomplete: 'Time ran out; some hosts were not checked.',
  chainScanState_matched: 'Matching', chainScanState_not_matching: 'Not matching: devices cannot connect to this host',
  chainScanState_unreachable: 'Not reachable', chainScanState_refused: 'This server may not connect to that address',
  chainScanState_wildcard: 'Wildcard host: give an address to connect to with LIVE_CHECK_HOST_MAP', chainScanState_not_scanned: 'Time ran out, not checked',
  chainScanBy_leaf: 'Matched by the pin of the site\'s own certificate.', chainScanBy_issuer: 'Matched by the authority\'s pin.',
  chainScanNotServed: '{0} pin(s) not seen in the chain. Unless that is a backup key you hold, the host may break at its next renewal.',
  chainScanBootstrapRow: 'Config API (pins compiled into apps)',
  chainScanBusy_scan_running: 'A check is already running.', chainScanBusy_scan_cooldown: 'Checked a moment ago; try again in a few seconds.',
  setupStepCerts: '2 · Certificates',
  setupCertsIntro: 'Every certificate to decide on before production, in one place. The button next to a row opens the page where it changes; the wizard itself changes no certificate.',
  setupCertsConfigApi: 'The Config API\'s own certificate (the app\'s first pins)',
  setupCertsConfigApiHint: 'The app embeds two pins of this certificate. The server-made (self-signed) certificate is fine in production because it is pinned; you may upload your own instead. A new certificate needs an app update, a switch to the backup key does not.',
  setupCertsMtls: 'mTLS: device certificates',
  setupCertsMtlsHint: 'Devices get their certificates from this server\'s client CA and renew them before they run out. The client CA\'s pin goes into the app code as clientCaPins (Code step).',
  setupCertsHosts: 'Pinned hosts',
  setupCertsHostsHint: 'Where each host\'s pins came from, when its certificate expires and whose key the backup pin trusts. For a host taken from a URL the backup pin is usually the issuing CA\'s.',
  setupCertsVault: 'Vault file expiry',
  setupCertsVaultHint: 'Vault files given an expiry. The expiry is a reminder; devices are still served the file.',
  setupCertsNoHosts: 'No pinned host yet.', setupCertsNoVault: 'No vault file with an expiry.',
  setupCertsMtlsOff: 'No mTLS Config API; this part matters once an mTLS listener exists.',
  setupCertsLoadError: 'Certificate facts could not be loaded',
  setupCertsOpen: 'Open', setupCertsOpenBootstrap: 'Bootstrap tab', setupCertsOpenMtls: 'mTLS tab', setupCertsOpenHost: 'Host page', setupCertsOpenVault: 'Vault tab',
  setupCertsColWhat: 'What', setupCertsColNow: 'Now', setupCertsColKey: 'Key', setupCertsColGo: 'Where it changes',
  setupCertsKeyKind: 'Key kind', setupCertsBackupKind: 'stored backup key', setupCertsServerCaKind: 'recovery door CA',
  setupCertsSubject: 'Certificate', setupCertsNames: 'Names (SAN)', setupCertsPins: 'Pins', setupCertsListeners: 'Listeners',
  setupCertsClientCaPin: 'Client CA pin (clientCaPins)', setupCertsDevices: 'Enrolled devices', setupCertsSource: 'Source', setupCertsScope: 'Config API',
  setupCertsSource_generated: 'server-made', setupCertsSource_uploaded: 'uploaded', setupCertsSource_fetched: 'from URL', setupCertsSource_manual: 'entered by hand',
  setupc_config_api_cert: 'Certificate validity', setupc_config_api_cert_why: 'Phones refuse an expired Config API certificate. The server renews it over the same key 30 days before the end (the pins stay); this row matters only when it cannot, or when that is turned off (CONFIG_API_CERT_AUTO_RENEW=false).',
  setupc_config_api_cert_source: 'Where the certificate is from', setupc_config_api_cert_source_why: 'Self-signed is safe because it is pinned. Upload your own on the Bootstrap tab if you have one.',
  setupc_config_api_backup_key: 'Backup key', setupc_config_api_backup_key_why: 'With a stored backup key a stolen key is replaced without an app update. Without one, regenerate the certificate once (needs an app update).',
  setupc_config_api_cert_name: 'The name phones connect to is in the certificate', setupc_config_api_cert_name_why: 'PinVault checks the pin, but the app\'s own name check (OkHttp) looks for the name in the certificate. Add it with EXTRA_CERT_SANS and "Renew (same key)" (the pins stay), or upload a certificate that carries it.',
  setupc_client_ca: 'Client CA validity', setupc_client_ca_why: 'The CA that signs device certificates. When it expires no device can renew; a CA change means every device enrolls again.',
  setupc_client_cert_ttl: 'Device certificate lifetime', setupc_client_cert_ttl_why: 'A short lifetime limits how long a stolen certificate works; devices renew with a third of it left.',
  setupc_enrollment_mode: 'Enrollment mode', setupc_enrollment_mode_why: 'Open mode accepts any phone; use tokens or enrollment codes in production.',
  setupc_p12_enrollment: 'Server-made keys (P12)', setupc_p12_enrollment_why: 'The private key travels from the server to the phone. Turn it off unless old apps need it.',
  setupc_recovery_door: 'Recovery door', setupc_recovery_door_why: 'Devices whose certificate expired get a new one here. Without it every expired device needs a new token.',
  setupc_server_ca: 'Server CA validity', setupc_server_ca_why: 'Signs the recovery door\'s certificate; the app pins this CA.',
  setupc_enrolled_devices: 'Enrolled devices', setupc_enrolled_devices_why: 'Devices with an active certificate.',
  setupc_host_cert: 'Certificate validity', setupc_host_cert_why: 'Phones refuse an expired certificate; refreshing the config does not extend it.',
  setupc_host_backup_pin: 'Backup pin', setupc_host_backup_pin_why: 'Whose key is the second pin? A backup key this server keeps is a one-click switch when the key is lost; a CA pin accepts every certificate that CA issues.',
  setupc_host_served_here: 'Served by this server', setupc_host_served_here_why: 'A target set up for tests (mock). In production enter the real server\'s pins.',
  setupc_host_client_cert: 'Host client certificate', setupc_host_client_cert_why: 'Validity of the shared client certificate handed to devices for this host.',
  setupc_vault_file: 'File expiry', setupc_vault_file_why: 'Upload a new file before it runs out.'
});

let setupCerts = null;

async function loadSetupCerts() {
  const res = await apiFetch('/api/v1/setup/certificates', { quiet: true });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  setupCerts = await res.json();
  // The last chain scan (kept in the server's memory; "never" after a restart).
  const scan = await apiFetch('/api/v1/pins/chain-scan', { quiet: true }).catch(() => null);
  setupChainScan = scan && scan.ok ? await scan.json() : { scanned: false };
}

function setupCertRow(c) {
  const go = setupCertAction(c);
  const key = 'cert:' + c.id + (c.configApiId ? ':' + c.configApiId : '');
  return `<tr data-setup-check="${esc(c.id)}" data-setup-level="${esc(c.level)}">
      <td>${setupLevelBadge(c.level)}</td>
      <td><b>${esc(t('setupc_' + c.id))}</b><div class="muted small">${esc(t('setupc_' + c.id + '_why'))}</div>${setupHowtoButton(key, c)}</td>
      <td class="mono small">${esc(c.current)}</td>
      <td class="small" data-setup-key-kind>${c.keyKind ? esc(c.keyKind) : '<span class="muted">—</span>'}</td>
      <td>${go}</td>
    </tr>${setupHowtoRow(key, c, c.configApiId)}`;
}

/** The button that opens the page where the row's certificate is changed. */
function setupCertAction(c) {
  const api = c.configApiId || '';
  switch (c.action) {
    case 'bootstrap': return `<button class="btn btn-secondary btn-sm" data-action="setupOpenBootstrap" data-arg0="${esc(api)}">${t('setupCertsOpenBootstrap')}</button>`;
    case 'mtls': return `<button class="btn btn-secondary btn-sm" data-action="setupOpenMtls" data-arg0="${esc(api)}">${t('setupCertsOpenMtls')}</button>`;
    case 'host': return `<button class="btn btn-secondary btn-sm" data-action="setupOpenHost" data-arg0="${esc(c.hostname || '')}" data-arg1="${esc(api)}">${t('setupCertsOpenHost')}</button>`;
    case 'vault': return `<button class="btn btn-secondary btn-sm" data-action="setupOpenVault" data-arg0="${esc(api)}">${t('setupCertsOpenVault')}</button>`;
    default: return '<span class="muted">—</span>';
  }
}

/** One line per check of a host: label and value. */
function setupCertHostFacts(rows) {
  return rows.map(c => `<div><span class="muted">${esc(t('setupc_' + c.id))}:</span> <span class="mono">${esc(c.current)}</span></div>`).join('');
}

/** The vault card's rows: one per file with an expiry. */
function setupCertVaultRows(rows) {
  return rows.map(c => `<tr data-setup-vault="${esc(c.key || '')}" data-setup-level="${esc(c.level)}">
      <td>${setupLevelBadge(c.level)}</td>
      <td><b>${esc(c.key || '')}</b><div class="muted small">${esc(c.configApiId || '')}</div>${setupHowtoButton('vault:' + (c.key || '') + ':' + (c.configApiId || ''), c)}</td>
      <td class="mono small">${esc(c.current)}</td>
      <td>${setupCertAction(c)}</td>
    </tr>${setupHowtoRow('vault:' + (c.key || '') + ':' + (c.configApiId || ''), c, c.configApiId)}`).join('');
}

function setupCertTable(rows) {
  return `<table class="data-table">
      <thead><tr><th></th><th>${t('setupCertsColWhat')}</th><th>${t('setupCertsColNow')}</th><th>${t('setupCertsColKey')}</th><th>${t('setupCertsColGo')}</th></tr></thead>
      <tbody>${rows.map(setupCertRow).join('')}</tbody>
    </table>`;
}

function setupCertsStep() {
  if (!setupCerts) {
    loadSetupCerts().then(drawSetup).catch(e => {
      const el = document.getElementById('setup-certs');
      if (el) el.innerHTML = `<div class="card"><div class="empty-msg">${t('setupCertsLoadError')}: ${esc(e.message)}</div></div>`;
    });
    return `<div id="setup-certs"><div class="loading">${t('loading')}</div></div>`;
  }
  const d = setupCerts;
  const checks = d.checks || [];
  const locale = lang === 'tr' ? 'tr-TR' : 'en-US';
  const when = iso => iso ? new Date(iso).toLocaleDateString(locale) : '—';
  const byAction = a => checks.filter(c => c.action === a && !c.hostname && !c.key);
  const ready = checks.filter(c => c.level === 'ok').length;

  const cert = d.configApiCert;
  const configApiCard = `
    <div class="card" id="setup-certs-config-api">
      <div class="card-head"><div class="card-title">${t('setupCertsConfigApi')}</div></div>
      <div class="card-hint">${esc(t('setupCertsConfigApiHint'))}</div>
      ${cert ? `<div class="muted small" style="margin-bottom:8px">
        <div><b>${t('setupCertsSubject')}:</b> <span class="mono">${esc(cert.subject)}</span> · ${esc(t('certValidUntil'))} ${esc(when(cert.notAfter))}</div>
        <div><b>${t('setupCertsNames')}:</b> <span class="mono">${esc((cert.subjectAltNames || []).join(', ') || '—')}</span></div>
        ${cert.keyKind ? `<div><b>${t('setupCertsKeyKind')}:</b> <span id="setup-certs-config-api-kind">${esc(cert.keyKind)}</span>${cert.backupKeyKind ? ` · ${esc(t('setupCertsBackupKind'))}: ${esc(cert.backupKeyKind)}` : ''}</div>` : ''}
        <div><b>${t('setupCertsPins')}:</b> <span class="mono">${(cert.pins || []).map(p => esc(p.slice(0, 16)) + '…').join(', ')}</span></div>
        <div><b>${t('setupCertsListeners')}:</b> ${(d.listeners || []).map(l => `<span class="mono">${esc(l.id)} :${esc(l.port)} ${esc(l.mode.toUpperCase())}</span>`).join(', ') || '—'}</div>
      </div>` : ''}
      ${setupCertTable(byAction('bootstrap'))}
    </div>`;

  const mtlsRows = byAction('mtls');
  const mtlsCard = `
    <div class="card" id="setup-certs-mtls">
      <div class="card-head"><div class="card-title">${t('setupCertsMtls')}</div></div>
      <div class="card-hint">${esc(t('setupCertsMtlsHint'))}</div>
      ${d.clientCa ? `<div class="muted small" style="margin-bottom:8px">
        <div><b>${t('setupCertsSubject')}:</b> <span class="mono">${esc(d.clientCa.subject)}</span> · ${esc(t('certValidUntil'))} ${esc(when(d.clientCa.notAfter))}</div>
        <div><b>${t('setupCertsClientCaPin')}:</b> <span class="mono" id="setup-certs-client-ca-pin">${esc(d.clientCa.pin)}</span></div>
        ${d.clientCa.keyKind ? `<div><b>${t('setupCertsKeyKind')}:</b> <span id="setup-certs-client-ca-kind">${esc(d.clientCa.keyKind)}</span>${d.serverCa && d.serverCa.keyKind ? ` · ${esc(t('setupCertsServerCaKind'))}: <span id="setup-certs-server-ca-kind">${esc(d.serverCa.keyKind)}</span>` : ''}</div>` : ''}
      </div>` : ''}
      ${mtlsRows.length ? setupCertTable(mtlsRows) : `<div class="muted">${esc(t('setupCertsMtlsOff'))}</div>`}
    </div>`;

  const hosts = d.hosts || [];
  const hostRows = hosts.map(h => {
    const rows = checks.filter(c => c.hostname === h.hostname && c.configApiId === h.configApiId);
    const worst = rows.some(c => c.level === 'fail') ? 'fail' : rows.some(c => c.level === 'warn') ? 'warn' : 'ok';
    const key = 'host:' + h.hostname + ':' + h.configApiId;
    return `<tr data-setup-host="${esc(h.hostname)}" data-setup-level="${worst}">
        <td>${setupLevelBadge(worst)}</td>
        <td><b>${esc(h.hostname)}</b><div class="muted small">${esc(h.configApiId)} · ${esc(t('setupCertsSource_' + h.source))}${h.mtls ? ' · mTLS' : ''}${h.servedHere ? ' · mock' : ''}</div>${setupHowtoHostButton(key, rows)}</td>
        <td class="small">${setupCertHostFacts(rows)}</td>
        <td><button class="btn btn-secondary btn-sm" data-action="setupOpenHost" data-arg0="${esc(h.hostname)}" data-arg1="${esc(h.configApiId)}">${t('setupCertsOpenHost')}</button></td>
      </tr>${setupHowtoHostRow(key, rows, h.configApiId)}`;
  }).join('');
  const hostsCard = `
    <div class="card" id="setup-certs-hosts">
      <div class="card-head"><div class="card-title">${t('setupCertsHosts')} (${hosts.length})</div></div>
      <div class="card-hint">${esc(t('setupCertsHostsHint'))}</div>
      ${hosts.length ? `<table class="data-table">
        <thead><tr><th></th><th>${t('hostname')}</th><th>${t('setupCertsColNow')}</th><th>${t('setupCertsColGo')}</th></tr></thead>
        <tbody>${hostRows}</tbody></table>` : `<div class="muted">${esc(t('setupCertsNoHosts'))}</div>`}
    </div>`;

  const vaultRows = setupCertVaultRows(checks.filter(c => c.action === 'vault'));
  const vaultCard = `
    <div class="card" id="setup-certs-vault">
      <div class="card-head"><div class="card-title">${t('setupCertsVault')}</div></div>
      <div class="card-hint">${esc(t('setupCertsVaultHint'))}</div>
      ${vaultRows ? `<table class="data-table">
        <thead><tr><th></th><th>${t('vaultKey')}</th><th>${t('setupCertsColNow')}</th><th>${t('setupCertsColGo')}</th></tr></thead>
        <tbody>${vaultRows}</tbody></table>` : `<div class="muted">${esc(t('setupCertsNoVault'))}</div>`}
    </div>`;

  return `
    <div id="setup-certs">
      <div class="card">
        <div class="card-head"><div class="card-title">${esc(t('setupReady', ready, checks.length))}</div></div>
        <div class="card-hint">${esc(t('setupCertsIntro'))}</div>
      </div>
      ${configApiCard}
      ${mtlsCard}
      ${hostsCard}
      ${setupChainScanCard()}
      ${vaultCard}
      <div class="form-actions">
        <button class="btn btn-secondary" data-action="setSetupStep" data-arg0="server">${t('setupBack')}</button>
        <button class="btn btn-primary" data-action="setSetupStep" data-arg0="app">${t('setupNext')}</button>
      </div>
    </div>`;
}

// ── Chain scan ("check every pinned host now", POST /api/v1/pins/chain-scan) ──
// Started by the operator only. Rows say which kind of pin carries a host and
// count the stored pins the host does not serve without judging them: a
// declared backup key is never served, a dead CA pin is not either.
let setupChainScan = null;
let setupChainScanBusy = false;
/** What was typed into the address field (kept across the redraws the scan causes). */
let setupChainScanUrl = '';

function setupChainScanCard() {
  const s = setupChainScan;
  const r = s && s.scanned ? s.result : null;
  const locale = lang === 'tr' ? 'tr-TR' : 'en-US';
  const rowFor = (h, label) => {
    const level = h.state === 'not_matching' ? 'fail'
      : (h.state === 'matched' && !(h.keyWarnings || []).length && !h.pinsNotServed) ? 'ok' : 'warn';
    const notes = [];
    if (h.matchedBy) notes.push(t('chainScanBy_' + h.matchedBy));
    if (h.pinsNotServed) notes.push(t('chainScanNotServed', h.pinsNotServed));
    notes.push(...fetchWarningTexts({ keyWarnings: h.keyWarnings, p256Cas: h.p256Cas }));
    if (h.error && h.state !== 'matched') notes.push(h.error);
    return `<tr data-chain-scan-host="${esc(h.hostname)}" data-chain-scan-state="${esc(h.state)}">
        <td>${setupLevelBadge(level)}</td>
        <td><b>${esc(label || h.hostname)}</b><div class="muted small">${esc(h.configApiId || '')}${(h.chainKeys || []).length ? ' · ' + esc(h.chainKeys.join(' ← ')) : ''}</div></td>
        <td class="small"><div>${esc(t('chainScanState_' + h.state))}</div>${notes.map(n => `<div class="muted">${esc(n)}</div>`).join('')}</td>
      </tr>`;
  };
  const rows = r ? [...(r.bootstrap ? [rowFor(r.bootstrap, t('chainScanBootstrapRow'))] : []), ...r.hosts.map(h => rowFor(h))].join('') : '';
  const sum = r?.summary;
  return `
    <div class="card" id="setup-chain-scan">
      <div class="card-head"><div class="card-title">${t('chainScanTitle')}</div></div>
      <div class="card-hint">${esc(t('chainScanHint'))}</div>
      <div class="form-group">
        <label for="chain-scan-bootstrap-url">${t('chainScanBootstrapLabel')}</label>
        <input id="chain-scan-bootstrap-url" class="form-input mono" placeholder="https://config.example.com" value="${esc(setupChainScanUrl)}">
        <div class="form-hint">${esc(t('chainScanBootstrapHint'))}</div>
      </div>
      <div class="form-actions" style="justify-content:flex-start">
        <button class="btn btn-primary" id="chain-scan-run" data-action="runChainScan" ${setupChainScanBusy ? 'disabled' : ''}>${t(setupChainScanBusy ? 'chainScanRunning' : 'chainScanRun')}</button>
      </div>
      ${!r ? `<div class="muted" id="chain-scan-never">${esc(t('chainScanNever'))}</div>` : `
        <div class="muted small" id="chain-scan-summary">${esc(t('chainScanAt', new Date(r.finishedAt).toLocaleString(locale)))} · ${esc(t('chainScanSummary', sum.hosts, sum.matched, sum.notMatching, sum.notChecked))}</div>
        ${s.stale ? `<div class="notice notice-warn" id="chain-scan-stale">${esc(t('chainScanStale'))}</div>` : ''}
        ${r.complete ? '' : `<div class="notice notice-warn">${esc(t('chainScanIncomplete'))}</div>`}
        ${rows ? `<table class="data-table"><thead><tr><th></th><th>${t('hostname')}</th><th>${t('setupCertsColNow')}</th></tr></thead><tbody>${rows}</tbody></table>` : ''}`}
    </div>`;
}

async function runChainScan() {
  if (setupChainScanBusy) return;
  const url = (document.getElementById('chain-scan-bootstrap-url')?.value || '').trim();
  setupChainScanUrl = url;
  setupChainScanBusy = true;
  drawSetup();
  try {
    const res = await apiFetch('/api/v1/pins/chain-scan', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: url ? JSON.stringify({ bootstrapUrl: url }) : ''
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) setupChainScan = { scanned: true, stale: false, result: data };
    else toast(i18n[lang]?.['chainScanBusy_' + data.reason] ? t('chainScanBusy_' + data.reason) : reasonError(data), 'error');
  } catch (e) {
    toast(t('error'), 'error');
  } finally {
    setupChainScanBusy = false;
    drawSetup();
  }
}

// Where the rows send the operator. Each opens the panel page the change is made on.
function setupOpenBootstrap(apiId) {
  const api = allApiConfigs.find(a => a.id === apiId && a.mode === 'tls') || allApiConfigs.find(a => a.mode === 'tls');
  if (api) { configApiTab = 'bootstrap'; toggleApiTree(api.id); } else showSection('bootstrap');
}
function setupOpenMtls(apiId) {
  const api = allApiConfigs.find(a => a.id === apiId && a.mode === 'mtls') || allApiConfigs.find(a => a.mode === 'mtls');
  if (api) { configApiTab = 'mtls'; toggleApiTree(api.id); } else showSection('mtls');
}
function setupOpenHost(hostname, apiId) {
  selectHostInApi(hostname, apiId || scopeId());
}
function setupOpenVault(apiId) {
  const api = allApiConfigs.find(a => a.id === apiId) || allApiConfigs[0];
  if (api) { configApiTab = 'vault'; toggleApiTree(api.id); }
}
