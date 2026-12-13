# sample-host

Bu deponun `demo-server`'ını ([../demo-server](../demo-server)) tek komutla Docker'da çalıştıran referans host. Android tarafı için [sample-client](../sample-client) bu host'a bağlanır.

Host iki şey sunar: pinlenmiş ve ECDSA ile imzalanmış bir pin config API'si (TLS) ve yönetim API'si ile web dashboard (HTTP).

---

## Gereksinimler

- Docker 24+ ve Docker Compose v2.17+ (`build.additional_contexts` için); üretim profili Compose 2.24.4+ ister
- `openssl`, `curl`, `jq`
- İlk build için internet (Gradle bağımlılıkları; upstream kaynak seçiliyse git clone)

## Hızlı başlangıç

```bash
./scripts/setup.sh              # .env, API anahtarı, parolalar, LAN IP, signing key (DEMO profili)
docker compose up -d --build    # ilk build 3-5 dk
./scripts/provision.sh          # mTLS Config API + host'un kendi pin kaydı
./scripts/smoke-test.sh         # hepsi PASS olmalı
./scripts/seed-vault.sh         # isteğe bağlı: örnek uygulamanın vault dosyaları
./scripts/client-config.sh      # Android client'a girilecek değerler
```

> **Bu kurulum demo profilidir.** Tek paylaşılan yönetim anahtarı var, iki kişi onayı ve canlı sertifika kontrolü kapalı, imza anahtarı sunucunun diskinde, yedek ve kurtarma anahtarı yok. `setup.sh` ve `client-config.sh` bunu her çalıştığında hatırlatır; cihazlara uygulanan ret sınırı da kapalıdır (`DEVICE_REFUSAL_RATE_LIMIT=0`). Uçtan uca testler bu profille çalışır (üretim profilli bir host'a karşı başlamayı reddeder). Gerçek kullanım için aşağıdaki [Üretim profili](#üretim-profili).

> **Uçtan uca testlerin APK'sı (`e2e` derlemesi) gerçek kullanıcı telefonuna kurulmaz.** Test kontrollerini taşır, herkesin bildiği debug anahtarıyla imzalıdır ve demo değerleriyle derlenir. Telefonlara yalnızca `release` derlemesi gider; o da demo değerleriyle derlenmez ([sample-client → Yayın derlemesi](../sample-client/README.md#yayın-derlemesi)).

`provision.sh` tekrar çalıştırılabilir; yalnızca eksik olanı ekler. mTLS Config API'si veritabanına kaydedilir ve container yeniden başladığında kendiliğinden açılır.

`seed-vault.sh` örnek uygulamanın Vault ekranındaki dosyaları, uygulamanın beklediği kurallarla yükler (var olanlara dokunmaz, `--force` yeniler):

| Dosya | Nerede | Politika | Şifreleme | Ne için |
|---|---|---|---|---|
| `sample-flags` | default-tls | public | plain | herkese açık demo dosyası |
| `sample-atrest` | default-tls | public | at_rest | sunucu diskinde şifreli ama **herkese açık**; gizli bilgi için değil |
| `sample-admin` | default-tls | api_key | plain | cihazdan inmez (yalnızca sunucu araçları) |
| `sample-model` | default-tls | public | plain | dosya deposu, config ile eşitlenir |
| `sample-secret`, `sample-mtls-secret` | **sample-mtls** | token_mtls | **user_auth** | gizli: sunucu dosyayı telefonun ekran kilidi anahtarına kilitler |
| `sample-e2e` | **sample-mtls** | token_mtls | end_to_end | gizli: cihazın RSA anahtarıyla gelir, telefon ekran kilidiyle saklar |

Gizli dosyalar için telefonun mTLS'e kayıtlı olması, ekran kilidinin olması ve her dosya için o cihaza üretilmiş bir token gerekir (dashboard → sample-mtls → Vault → dosya → Token). Ayrıntı: [sample-client](../sample-client/README.md#gizli-dosyalar).

Dashboard: `http://localhost:6650/`. İlk istekte API anahtarını sorar; anahtar `.env` içindeki `API_KEY`. Anahtar yalnızca o tarayıcı sekmesinde (sessionStorage) tutulur; sekme kapanınca yeniden sorulur.

`client-config.sh` iki değeri sunucudan kendisi çıkarır:

- `host.clientCaPin`: cihaz sertifikalarını imzalayan istemci CA'sının pin'i. Sunucu bu CA'yı bir uçta yayımlamaz; betik onu container içinde `data/certs/client-ca.jks`'ten `keytool` ile okur, olmazsa sunucunun açılış log'undaki `client CA — SPKI …` satırından alır. Uygulama kayıtta ve her yenilemede gelen zincirin bu CA'nın imzasını taşımasını ister: kayıt yanıtını yolda değiştiren biri kendi CA'sıyla imzaladığı sertifikayı kurduramaz.
- `host.tlsScope` / `host.mtlsScope` (serverScope): yalnızca sunucu imzalı config'e `configApiId` yazıyorsa doldurulur. Yazmayan bir sunucu sürümüyle bu bağlama açık olsaydı uygulama hiçbir config'i kabul etmezdi; betik bu durumda iki değeri boş bırakır ve uyarır. Sunucu `configApiId` ve `X-Vault-Signature-V2` yazmaya başlayınca betiği yeniden çalıştır.

Dashboard'da işlem yapıp sonucunu telefonda doğrulayan uçtan uca testler [sample-e2e](../sample-e2e)'de.

---

## Sunucu kaynağı

Image, `demo-server` kaynağını `pinvault-server` adlı build context'inden alır. `.env` ile seçilir:

| Ayar | Kaynak |
|---|---|
| `PINVAULT_SERVER_SRC` boş (varsayılan) | Upstream git: `PINVAULT_REPO` @ `PINVAULT_REF` |
| `PINVAULT_SERVER_SRC=../demo-server` | Bu depodaki `demo-server/`, yayınlanmamış değişiklikler dahil |

`./scripts/setup.sh --server-src ../demo-server` ya da `--server-ref <dal, etiket ya da commit>` bunları her profilde `.env`'e yazar (dizin denetlenir). Üretim profili ayrıca dal ve etiket adını reddeder (40 haneli commit SHA'sı ister). Upstream'e dönmek için `.env`'deki `PINVAULT_SERVER_SRC` satırını sil.

### Sunucunun JDK'sı

Sunucu varsayılan olarak Dockerfile'daki sabitlenmiş JDK 17 imajında çalışır. `.env`'deki `PINVAULT_RUNTIME_IMAGE` başka bir JRE imajı seçer; sunucu JDK 17 hedefiyle derlendiği için daha yeni bir JRE onu değiştirmeden çalıştırır. **JDK 27, TLS 1.3'te kuantum sonrası hibrit anahtar değişimini (`X25519MLKEM768`) varsayılan olarak açar:** bugün kaydedilen trafiğin ileride çözülmesine karşı (SECURE_OPERATIONS "Secrets in recorded traffic"). iOS 26 bu grubu sunar; Android henüz sunmaz, klasik grupla devam eder.

```bash
docker pull eclipse-temurin:27-jre
docker image inspect --format '{{index .RepoDigests 0}}' eclipse-temurin:27-jre
# .env: PINVAULT_RUNTIME_IMAGE=eclipse-temurin:27-jre@sha256:<yukarıdaki özet>
docker compose up -d --build
```

2026-12-09'da `eclipse-temurin:27-jre` (27.0.1.1) ile denendi: dört TLS dinleyicisi de hibrit grupla cevap veriyor, uçtan uca senaryolar geçiyor. Açılışta iki JDK uyarısı görünür (SQLite sürücüsünün yerel kod yüklemesi, Netty'nin `sun.misc.Unsafe` kullanımı); bugün hiçbir şeyi durdurmazlar. Geri dönmek için satırı boşalt ve yeniden derle.

Kaynak değiştikten sonra `docker compose up -d --build` yeterli. Yerel dizindeki çalışma verisi (`pinvault.db`, `certs/`, `signing-key.pem`, `build/`) image'a girmez; yalnızca `settings.gradle.kts`, `build.gradle.kts` ve `src/` kopyalanır.

## Portlar

| Dış port | Container | Protokol | İçerik |
|---|---|---|---|
| `6650` | `8080` | HTTP, **yalnızca bu makine** | Yönetim API'si ve web dashboard (`HOST_HTTP_BIND=127.0.0.1`) |
| `6655` | `8082` | HTTPS, sunucu sertifikası, **varsayılan olarak yalnızca bu makine** | Yönetim API'si şifreli (`HOST_MANAGEMENT_TLS_BIND=127.0.0.1`). Telefonlar ve uçtan uca testler bu porta ağdan bağlanmaz. Demo profilinde başka makineden dashboard için `HOST_MANAGEMENT_TLS_BIND=0.0.0.0`; üretim profilinde her durumda yalnızca bu makine |
| `6651` | `8081` | HTTPS, self-signed | Config API: `/api/v1/certificate-config`, enrollment, vault ve cihaz raporları (telemetri) |
| `6652` | `8092` | HTTPS + istemci sertifikası | mTLS Config API (`provision.sh` açar) |
| `6653` | `8443` | HTTPS, sunucu üretimi sertifika | Mock TLS hedef host `mock-tls.sample` (`provision.sh` açar). Üretim profilinde yayımlanmaz |
| `6654` | `8444` | HTTPS + istemci sertifikası | Mock mTLS hedef host `mock-mtls.sample` (`provision.sh` açar). Üretim profilinde yayımlanmaz |
| `6656` | `8083` | HTTPS, sunucu CA'sının imzaladığı sertifika | Kurtarma kapısı: istemci sertifikası istemez, yalnızca sertifika yenileme. Süresi dolmuş sertifikalı telefon buradan yeniler; uygulama bu porta sunucu CA'sının pin'iyle bağlanır |

`.env` içinde `HOST_HTTP_PORT` / `HOST_MANAGEMENT_TLS_PORT` / `HOST_HTTPS_PORT` / `HOST_MTLS_PORT` / `HOST_MOCK_TLS_PORT` / `HOST_MOCK_MTLS_PORT` / `HOST_RECOVERY_PORT` ile değişir. Düz HTTP yönetim portu ağa kapalıdır; API anahtarı ağda şifresiz dolaşmaz. Şifreli yönetim portu da varsayılan olarak yalnızca bu makineye açıktır. Demo profilinde başka bir makineden yönetmek için `.env`'e `HOST_MANAGEMENT_TLS_BIND=0.0.0.0` yazılıp `docker compose up -d` çalıştırılır, sonra `https://<host>:6655` (tarayıcı kendinden imzalı sertifika uyarısı verir); ya da SSH tüneli. Üretim profilinde iki yönetim portu da yalnızca `127.0.0.1`'e açılır; uzaktan yönetim VPN ya da SSH tüneliyle yapılır (`ssh -L 6655:127.0.0.1:6655 kullanici`, sonra `https://localhost:6655`). Telefonların yönetim portuna ihtiyacı yoktur: raporları da Config API portuna gider. Mock host adları gerçek DNS'te yoktur; örnek uygulama onları `host.ip`'ye çözümler.

---

## Güvenlik modeli

- **API anahtarı zorunlu.** Anonim admin kapalı; `API_KEY` boşsa compose başlamaz. Yönetim uçları iki portta da `X-API-Key` ister. Yönetim işlemleri yalnızca yönetim portlarında: vault yönetimi (yükleme, silme, politika, token, dağıtım listesi) `/api/v1/config-apis/<kimlik>/vault/…` altındadır, Config API portları (`6651`, `6652`) yalnızca cihazın indirmesini, raporunu ve anahtar kaydını sunar. Tarayıcıdan gelen yönetim yazımları ancak sunucunun kendi sayfasından (aynı köken) ve JSON ya da `X-API-Key` / `X-PinVault-Admin` başlığıyla kabul edilir; dashboard anahtarı tarayıcı sekmesi kapanınca silinen oturum belleğinde (sessionStorage) tutar.
- **Parolalar zorunlu.** Sunucu `KEYSTORE_PASSWORD`, `VAULT_AT_REST_PASSWORD` ve (sunucuda yerel imzalayıcı varsa) `SIGNING_KEY_PASSWORD` olmadan açılmaz; `setup.sh` üçünü de demo profilinde de üretir. `ALLOW_DEMO_SECRETS=true` sunucuyu kaynak koddaki demo parolalarıyla açar: yalnızca kullan-at denemeler içindir, sample-host kullanmaz, üretim profili `false` sabitler. Cihazların çağırdığı uçlar (config indirme, enrollment, vault indirme, telemetri) anahtarsız açıktır; hepsi TLS üzerinden ve pinli.
- **Config imzalı.** Her config cevabı `data/signing-key.pem` ile imzalanır ve `issuedAt/expiresAt` taşır. Client imzasız, süresi geçmiş ya da eski bir config'i uygulamaz.
- **Signing key (demo) host'ta durur, diskte şifreli.** `setup.sh` anahtarı `0600` izinle üretir; sunucu ilk açılışta `SIGNING_KEY_PASSWORD` ile şifreler (dosya `ENCv1:` ile başlar; host'taki araçlar public yarısını `GET /api/v1/signing-key`'den okur); `data/` ile birlikte container'a bağlanır ve git'e girmez. Public yarısı client'a gömülür. Üretim profili tek ve diskteki bir anahtarı kabul etmez: en az iki imzalayıcı, en az biri HSM ya da KMS ([Üretim profili](#üretim-profili)).
- **Enrollment token ile.** `ENROLLMENT_MODE=token`: mTLS sertifikası yalnızca admin'in ürettiği tek kullanımlık token'la alınır. Çok cihaz için panelden bir **kayıt politikası** açılabilir: tek kod, en fazla N cihaz, gün sınırı ve istenirse her cihaz için yönetici onayı (Client Sertifikaları → Kayıt politikaları; onay bekleyenler aynı sekmede). Kod verilemeyen cihazlar için aynı sekmedeki **Kodsuz başvurular** anahtarı açılabilir: cihaz hiçbir şey girmeden başvurur, her başvuru onay bekler; telefon ve panel aynı doğrulama kodunu gösterir. İptal edilen bir kimlik iptal edilmiş kalır; aynı kimlikle yeniden kayıt için listede **Kimliği unut**'a basılır (eski sertifikası ve anahtarı reddedilmeye devam eder).
- **TLS sertifikası LAN IP'yi içerir.** Container, Mac'in LAN IP'sini göremez; `HOST_LAN_IP` (ve telefonlar bir adla bağlanıyorsa `PUBLIC_HOST`, ayrıca `.env`'deki `EXTRA_CERT_SANS`) sunucuya `EXTRA_CERT_SANS` olarak geçer ve sertifika üretilirken SAN listesine eklenir. Yoksa telefon hostname doğrulamasında bağlantıyı reddeder ([Sunucu sertifikasına alan adı](#sunucu-sertifikasına-alan-adı)).
- **Telemetri şifreli ve pinlidir, Config API portundan gider.** Client'ın bağlantı olayları `6651`'deki rapor uçlarına (`POST /api/v1/connection-history/client-report` ve `…/config-update-report`) config sunucusunun pin'leriyle gönderilir; telefon yönetim portuna hiç bağlanmaz. Bu uçlar anahtarsızdır (cihazlar yönetim anahtarı taşımaz): sunucu alanları doğrular ve adres/cihaz başına sınırlar (`REPORT_RATE_LIMIT`, `REPORT_DEVICE_RATE_LIMIT`), yine de raporlar bir güvenlik kanıtı değil, işletim bilgisidir.
- **Dosya izinleri.** `data/` altındaki anahtar depoları (`*.jks`), veritabanı ve imza anahtarı yalnızca servis kullanıcısına açıktır (container `umask 077` ile çalışır, açılışta izinler düzeltilir). Tek istisna, içinde yalnızca herkese açık pin'ler olan `data/certs/demo-server.pins`. Betikler yönetim anahtarını ve PIN'leri komut satırına yazmaz (komut satırı makinedeki herkese görünür).

`smoke-test.sh` bunların hepsini çalışan container'a karşı doğrular: imzayı `openssl` ile kontrol eder, sertifika pin'ini ve SAN'ı okur, yönetim uçlarının anahtarsız 401 döndüğünü ve `ping-remote` enjeksiyon denemesinin 400 aldığını görür.

---

## Konfigürasyon (`.env`)

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `SAMPLE_PROFILE` | `demo` | `demo` ya da `production`; `setup.sh` ve `client-config.sh` buna göre davranır (sunucu okumaz). [Üretim profili](#üretim-profili) |
| `HOST_HTTP_PORT` | `6650` | Yönetim portunun host tarafı |
| `HOST_MANAGEMENT_TLS_BIND` | `127.0.0.1` | Şifreli yönetim portunun (6655) açıldığı adres. `0.0.0.0`: başka makineden dashboard (yalnızca demo; üretim profili yok sayar) |
| `HOST_HTTPS_PORT` | `6651` | Config API portunun host tarafı |
| `HOST_LAN_IP` | `setup.sh` bulur | Telefonların bu makineye ulaştığı IP; sertifika SAN'ına girer |
| `PUBLIC_HOST` | boş | Telefonlar IP yerine bir adla bağlanıyorsa o ad (`setup.sh --public-host`): SAN'a, uygulamanın adresine (`client-config.sh`) ve pin kaydına (`provision.sh`) girer |
| `EXTRA_CERT_SANS` | boş | Sertifikaya girecek başka adlar ya da IP'ler (virgülle); LAN IP ve `PUBLIC_HOST` zaten girer |
| `TARGET_HOST` | `www.example.com` | Örnek uygulamanın pin'lediği ve bağlandığı gerçek HTTPS sitesi; `client-config.sh` ve uçtan uca testler buradan okur. En az üç parçalı bir ad (joker alan adı testi için). Kimsenin gerçek sunucusu yazılmaz: `www.example.com` gibi örnekler için ayrılmış bir ad kullanılır |
| `API_KEY` | `setup.sh` üretir | Yönetim API'si ve dashboard anahtarı |
| `PINVAULT_REPO` / `PINVAULT_REF` | upstream / `main` | Upstream kaynak ve sürüm. Üretim profili dal ya da etiket adını kabul etmez: 40 haneli commit SHA'sı ya da `PINVAULT_SERVER_SRC` |
| `PINVAULT_SERVER_SRC` | boş | Yerel `demo-server` dizini (bu depoda `../demo-server`); doluysa upstream yerine kullanılır |
| `PINVAULT_SERVER_CONTEXT` | `setup.sh --production` yazar | Yalnızca üretim: compose'un derlediği kaynak, ya yerel dizin ya da `PINVAULT_REPO#<SHA>:demo-server`. Elle yazılmaz; `PINVAULT_REF` ya da `PINVAULT_SERVER_SRC` değişince `setup.sh --production` yeniden çalıştırılır, yoksa sunucu açılmaz |
| `ENROLLMENT_MODE` | `token` | `token` önerilir; `open` deviceId ile kayda izin verir (yalnızca demo) |
| `DEVICE_ID_BINDING` | boş (`bound`) | mTLS'te sertifikanın hangi cihaz kimliğine bağlı sayıldığı. `bound`: kayıtta söylenen kimlik de sayılır; cihaza bağlı token'la kaydolan gerçek cihaz bu iddiayı geri alır. `proven`: yalnız kanıtlanmış kimlik (her token'ı cihaza bağlıyorsanız) |
| `CLIENT_CERT_TTL_DAYS` | `90` | CSR ile kayıt olan cihazların sertifika ömrü (gün); ömrünün son üçte birinde kendiliğinden yenilenir |
| `ALLOW_TEST_HOOKS` | boş | `true`: kısa ömürlü sertifika kancası açılır (`POST /api/v1/test-hooks/client-cert-ttl`). Yalnızca testler; uçtan uca testler `env-override.sh` ile geçici açar. Üretim profilinde açılamaz (`ALLOW_ANONYMOUS_ADMIN` da): compose `false` sabitler, sunucu `true` ile açılmaz |
| `DEVICE_REFUSAL_RATE_LIMIT` | demo `0`, üretim sunucu varsayılanı (300) | Bir adresin 10 dakikada toplayabileceği reddedilen istek sayısı. Demo profilinde sınır yoktur: Docker Desktop arkasında bütün cihazlar tek adresten görünür ve uçtan uca testler bilerek çok sayıda reddedilen istek yapar. Üretimde `0` yazma |
| `REPORT_RATE_LIMIT`, `REPORT_DEVICE_RATE_LIMIT`, `DEVICE_KEY_RATE_LIMIT`, `DEVICE_KEY_LIMIT`, `VAULT_MAX_FILE_BYTES`, `MTLS_RESTART_MIN_INTERVAL_SECONDS` | sunucu varsayılanı | Kötüye kullanım sınırları: cihaz raporları, cihaz anahtarı kaydı, vault dosya boyutu, mTLS dinleyicilerinin yeniden başlatılma aralığı |
| `CONFIG_API_ADMIN_ROUTES` | boş = `on` bu demoda (sunucunun kendi varsayılanı 2.6.0'dan beri `off`; üretim: `off`) | `off`: cihazların ulaştığı Config API portları yalnızca cihaz uçlarını yanıtlar; yönetim uçları anahtarla bile `403`, yönetim yalnızca yönetim portunda |
| `ATTESTATION_ENABLED` | boş = `true` | `/api/v1/attest*` uçları: uygulama kendini ve cihazı ölçer, raporu Keystore anahtarıyla imzalar; sunucu karar verir, geçene `PinVault-Token` (5 dk) ve gerideyse imzalı config verir ([ATTESTATION.md](../ATTESTATION.md)) |
| `ATTESTATION_KEY_POLICY` | boş = `warn` (üretim: `enforce`) | Cihaz anahtarının ilk kaydında donanım belgesi: `off` bakmaz, `warn` varsa denetler ve sonucu saklar, `enforce` belgesiz kaydetmez (paket adı + imza SHA-256 şart; compose üretim dosyası sabitler, sunucu başka değerle açılmaz). iPhone'da bu belge yoktur: `APP_ATTEST_APP_IDS` ile App Attest yerine geçer, yoksa iPhone reddedilir |
| `ATTESTATION_POLICY_DEFAULT` | boş = `strict` (üretim: `production`, sabit) | Politikası kaydedilmemiş Config API: `strict` root/emülatör/debugger/hook/klon reddeder, `lenient` hepsini uyarı sayar. `production` = `strict` + yazılım anahtarı, Play Integrity ve App Attest de reddedilir; kök, emülatör, debuggable, hook, uygulama bütünlüğü ve yazılım anahtarı kodda sabittir: kayıtlı politika bunları gevşetemez, panelden gevşetmek iki kişi onayı ister. Panelden Config API başına değişir |
| `ATTESTATION_TOKEN_TTL_SECONDS`, `ATTESTATION_INTERVAL_SECONDS`, `ATTESTATION_NONCE_TTL_SECONDS`, `ATTESTATION_REVEAL_REASONS` | sunucu varsayılanı (300, 300, 120, `false`) | Token ömrü, yeniden attestation aralığı, nonce ömrü, ret nedenleri cihaza söylensin mi |
| `ATTESTATION_RATE_LIMIT`, `ATTESTATION_DEVICE_RATE_LIMIT` | sunucu varsayılanı (60, 30) | 10 dakikada adres ve cihaz başına attestation; `0` sınırı kaldırır |
| `ATTESTATION_DEVICE_LIMIT` | sunucu varsayılanı (100000) | Config API başına kayıtlı attestation cihazı tavanı; aşan yeni cihaz `503 device_limit_reached` alır, bilinenler çalışmaya devam eder |
| `PLAY_INTEGRITY_DECRYPTION_KEY`, `PLAY_INTEGRITY_VERIFICATION_KEY` | boş (kapalı) | Play Console → App integrity → yanıt şifreleme anahtarları (Base64, ikisi birlikte). Verilince host, raporun taşıdığı Play Integrity kararını kendisi çözüp doğrular ve politikadaki `play_integrity` / `play_integrity_missing` bayraklarını kaldırır; boşsa token yalnızca saklanır ([ATTESTATION.md §11](../ATTESTATION.md#11-play-integrity-optional)). Uygulama tarafı: `sample-client`'ta `host.playIntegrityProjectNumber` |
| `PLAY_INTEGRITY_PACKAGE_NAMES`, `PLAY_INTEGRITY_DEVICE_LEVEL`, `PLAY_INTEGRITY_REQUIRE_APP_RECOGNIZED`, `PLAY_INTEGRITY_TOKEN_MAX_AGE_SECONDS`, `PLAY_INTEGRITY_MAX_AGE_SECONDS` | `ATTESTATION_PACKAGE_NAMES`, `device`, `true`, 600, 86400 | Kararın adını vermesi gereken paket; en düşük cihaz seviyesi (`basic`/`device`/`strong`); uygulama Play'de tanınmalı mı (lab: `false`); token ne kadar eski olabilir; doğrulanmış karar kaç saniye geçerli sayılır |
| `APP_ATTEST_APP_IDS`, `APP_ATTEST_ROOT_CA_FILE` | boş (kapalı); üretim örneği dosyayı `/data/apple-app-attestation-root.pem` yazar | iPhone uygulamaları için Apple App Attest: uygulama kimlikleri (`EKIPKIMLIGI.bundle.id`, virgülle) ve Apple'ın kök sertifikasının container içindeki yolu (bir kez indirilip `data/` altına konur; kimlikler yazılıyken dosya yoksa sunucu açılmaz). Verilince sunucu App Attest belgelerini kendisi doğrular; `ENROLLMENT_ATTESTATION`, `USER_AUTH_ATTESTATION` ve `ATTESTATION_KEY_POLICY` (`warn`/`enforce`) iPhone'dan Android donanım belgesi yerine bunu kabul eder, her yerde o işe bağlı ayrı bir belge ister. Boşsa bu üç `enforce` her iPhone'u reddeder (sunucu açılışta uyarır). Apple'ın belgesi uygulamanın ve cihazın gerçek olduğunu gösterir; telefonun jailbreak'li olmadığını ve anahtarın nerede durduğunu göstermez ([ATTESTATION.md §12](../ATTESTATION.md#12-apple-app-attest-optional-ios)) |
| `APP_ATTEST_ENVIRONMENT`, `APP_ATTEST_MAX_AGE_SECONDS` | `production`, 86400 | Belgenin ortamı: `production` (App Store, TestFlight) ya da `development` (Xcode'dan kurulan yapı, yalnızca deneme); doğrulanmış belge kaç saniye geçerli sayılır |
| `ATTESTATION_IOS_TEAM_IDS`, `ATTESTATION_MIN_IOS_VERSION` | boş (denetlenmez) | iPhone raporunda uygulamayı imzalayan Apple ekip kimlikleri (10 karakter, virgülle) ve kabul edilen en eski iOS sürümü (ör. `17.4`); paket adı `ATTESTATION_PACKAGE_NAMES` ile denetlenir |
| `MOCK_HOST_REQUIRE_TOKEN` | boş (`false`; üretim: `true`, sabit) | `true`: mock host'lar geçerli `PinVault-Token` olmadan `401` döner; kendi API'nin yapacağının provası (`SERVER_IMPLEMENTATION_GUIDE.md`) |
| `PINVAULT_TOKEN_ALG` | boş = `ES256` (üretim: `ES256`, sabit) | PinVault-Token imzası. `ES256`: token'ı yalnızca sunucudaki özel anahtar imzalar, API'ler açık anahtarla doğrular (`/api/v1/attestation/jwks`, API anahtarı gerekmez); ele geçirilen bir API token üretemez. `HS256`: imzalayan ve doğrulayan aynı ortak sır, henüz geçmemiş API'ler için |
| `MOCK_HOST_TOKEN_AUDIENCES` | boş = bu sunucunun bütün Config API'leri | Mock host'ların kabul ettiği token `aud`'ları, virgülle. `aud` her zaman denetlenir |
| `PINVAULT_PROOF_PER_KEY_LIMIT` | boş = `600` | İstek başına PinVault-Proof istenirken bir cihaz anahtarının mock host'un tekrar önbelleğinde tutabileceği proof sayısı (her biri en çok 120 sn kalır). Aşılınca, ya da önbellek tamamen dolunca, `429 rate_limited` (`proof_quota` / `proof_busy`) ve `Retry-After`. `0` sınırı kaldırır |
| `PINVAULT_TOKEN_REQUIRE_CERT_BINDING` | boş (`false`) | `MOCK_HOST_REQUIRE_TOKEN` ile: token yalnızca, `cnf.x5t#S256` ile adını verdiği istemci sertifikasıyla gelen mTLS isteğinde geçer (TLS mock host her isteği reddeder). Telefondan alınmış bir token başka yerden kullanılamaz ([ATTESTATION.md §5](../ATTESTATION.md#5-the-token)) |
| `PLAY_INTEGRITY_STALE_PASS_SECONDS` | boş = `PLAY_INTEGRITY_MAX_AGE_SECONDS` | Saklı bir "geçti" kararı token taşımayan turları kaç saniye kapsar; uygulamanın sağlayıcı aralığının (varsayılan 6 sa) biraz üstü önerilir (ör. `25200`) |
| `PLAY_INTEGRITY_REQUIRE_V2`, `APP_ATTEST_REQUIRE_V2` | boş = `false` (üretim: `true`, sabit) | Eski (v1) kararları reddet: Play Integrity token'ı cihaz kimliğine, App Attest belgesi raporun kendisine bağlı olmalı (ATTESTATION.md §11, §12). Kapalıyken v1 geçer, `play_integrity_v1` / `app_attest_v1` uyarısıyla |
| `PLAY_INTEGRITY_REQUIRE_LICENSED` | boş = `false` | `appLicensingVerdict` `LICENSED` olmalı (uygulama Play'den alınmış) |
| `ATTESTATION_TRUSTED_BOOT_KEYS` | boş | Kilitli bootloader'da `SelfSigned` açılışı kabul edilen işletim sistemlerinin `verifiedBootKey` özetleri (64 hex, virgülle; GrapheneOS, CalyxOS). Hatalı değerle sunucu açılmaz |
| `HOST_CLIENT_CERT_REQUIRE_GRANT` | boş = `true` (demo `.env`: `false`; üretim: `true`, sabit) | Host istemci sertifikası (bütün filonun paylaştığı tek özel anahtar) yalnızca cihaz host ACL'inin adını yazdığı cihazlara; ACL'siz kapsam kimseye vermez (403). `false`: ACL'siz kapsam her kayıtlı cihaza verir |
| `VAULT_DOWNLOAD_CONCURRENCY`, `VAULT_DOWNLOAD_CONCURRENCY_TOTAL` | sunucu varsayılanı (4, 16) | Aynı anda sunulan vault indirmesi, adres başına ve toplam; her indirme dosyayı bütün olarak bellekte tutar |
| `ENROLLMENT_ATTESTATION`, `ENROLLMENT_P12`, `USER_AUTH_REQUIRE_PER_USE` | boş (üretim: `enforce`, `off`, `true`) | Kayıtta donanım belgesi, P12 ile kaydın kapatılması, ekran kilitli dosyada her kullanımda onay. Bu adları tanımayan bir sunucu sürümü onları yok sayar; derlediğin sürümde geçtiklerini doğrula. iPhone'lar için `APP_ATTEST_APP_IDS` gerekir |
| `INTEGRITY_VERIFICATION`, `INTEGRITY_VERIFIER_COMMAND` | boş (`off`) | Kayıtta cihaz bütünlüğü: uygulama `integrityTokenProvider` ile bir Play Integrity token'ı gönderir, sunucu komutla çözer. Doğrulayıcı imajda: `/opt/pinvault/scripts/play-integrity-verify.sh`; `INTEGRITY_PLAY_PACKAGE` ve `INTEGRITY_PLAY_SERVICE_ACCOUNT_FILE` (servis hesabı JSON'u, `data/` altında, izinler 600) ister. Önce `warn` ile gerçek bir telefonda dene, sonra `enforce` |
| `CONFIG_TTL_SECONDS` | `86400` | İmzalı config'in geçerlilik süresi |
| `SIGNING_KEY_PASSWORD` | `setup.sh` üretir | İmzalama anahtarı diskte AES-256-GCM ile şifrelenir; düz metin bir anahtar dosyası (eski kurulum, `signing-keys.sh install`) ilk açılışta şifrelenir. Sunucuda yerel imzalayıcı varken boşsa sunucu açılmaz |
| `ALLOW_DEMO_SECRETS` | boş | `true`: parolalar boşken sunucu kaynak koddaki demo değerleriyle açılır. Yalnızca kullan-at denemeler; üretim profilinde sabit `false` |
| `FETCH_ALLOW_PRIVATE_TARGETS` | demo `true` (`setup.sh` yazar), üretim boş | "URL'den sertifika al" (host ekleme, sertifikayı URL'den yenileme) yalnızca `true` iken bu makineye (loopback) ve yerel ağ adreslerine bağlanır; bulut meta veri adreslerine hiçbir zaman. Demo profili bu makinedeki ve LAN'daki deneme host'larını pinlediği için açar |
| `TRUSTED_PROXIES` | boş | Host bir ters vekilin (Cloudflare tüneli, yük dengeleyici) arkasındaysa vekilin adresleri (IP ya da CIDR, virgülle). Yalnızca bu adreslerden gelen bağlantının `CLIENT_IP_HEADER` başlığı okunur; böylece IP başına sınırlar, ret sayaçları, denetim kaydı ve istek logu vekilin değil cihazın adresini kullanır. Başkasının gönderdiği başlık yok sayılır. Hatalı bir değer sunucuyu açtırmaz |
| `CLIENT_IP_HEADER` | `X-Forwarded-For` | Gerçek adresin geldiği başlık. `X-Forwarded-For` sağdan okunur, güvenilen vekiller atlanır; Cloudflare için `CF-Connecting-IP` |
| `LOG_LEVEL_CONFIG_API_ACCESS` | `INFO` | Config API ve kurtarma portlarındaki her cihaz isteği için bir log satırı (`docker logs pinvault-host`): durum, yol (sorgu kısmı olmadan), istemci adresi, cihaz kimliği, süre. `OFF` kapatır |
| `MANAGEMENT_BIND`, `MANAGEMENT_ALLOWED_HOSTS` | `0.0.0.0`, `localhost:<HOST_HTTP_PORT>,127.0.0.1:<HOST_HTTP_PORT>` | Yönetim dinleyicisi container içinde her arayüzü dinler (dışarıya açılışı `HOST_HTTP_BIND` belirler). Yalnızca anahtarsız modda (`ALLOW_ANONYMOUS_ADMIN`, testler) önemli: sunucu istekleri yalnızca bu adreslerle gelirse cevaplar |
| `ADMIN_ALLOWED_ORIGINS` | boş | Dashboard `Host` başlığını değiştiren bir ters vekilin arkasındaysa onun adresi (yoksa yönetim yazımları 403) |
| `PINVAULT_UID`, `PINVAULT_GID` | `10001` | Sunucunun çalıştığı kullanıcı. Aşağıya bak: [Container kullanıcısı](#container-kullanıcısı) |
| `ENROLLMENT_TOKEN_TTL_SECONDS` | `86400` | Kayıt token'ının geçerlilik süresi |
| `ENROLLMENT_REQUEST_TTL_HOURS` | `24` | Onay bekleyen başvurunun ömrü (saat); cevaplanmayan başvuru düşer, telefon yeniden başvurur |
| `OPEN_ENROLLMENT_RATE_LIMIT` | `20` | Kodsuz başvurularda bir IP adresinden 10 dakikada en fazla yeni başvuru; `0` sınırı kaldırır |
| `OPEN_ENROLLMENT_MAX_PENDING` | `50` | Aynı anda onay bekleyebilecek en fazla kodsuz başvuru |
| `VAULT_AT_REST_PASSWORD` | `setup.sh` üretir | Sunucu diskindeki vault dosyalarının (at_rest ve cihaza özel) parolası. Boşsa sunucu açılmaz; `ALLOW_DEMO_SECRETS=true` ile boş bırakılırsa **şifreleme yalnızca etikettir**, aşağıya bak |
| `VAULT_AT_REST_PASSWORD_PREVIOUS` | boş | Parolayı değiştirirken eskisi: sunucu açılışta dosyaları yeni parolaya geçirir, sonra silinir |
| `VAULT_AT_REST_BIND_LEGACY` | boş | Yalnızca 2.10.0'dan eski bir veritabanını yükseltirken, tek bir açılış için `true`: o sürümlerde yazılmış vault dosyaları hangi dosyaya ait olduklarını söylemez ve bu ayar olmadan açılmaz. Açılıştan sonra silinir |
| `CERT_EXPIRY_WARN_DAYS` | `30` | Sertifika süre uyarısı eşiği |
| `CONFIG_API_CERT_AUTO_RENEW` | boş = açık | Config API sertifikasının süresi dolmadan sunucu onu aynı anahtarla kendisi uzatır: pin'ler değişmez, Config API birkaç saniyeliğine yeniden başlar, Denetim Kaydı'nda "system" görünür. `false` kapatır |
| `CONFIG_API_CERT_RENEW_DAYS` | `30` | Bitişe kaç gün kala uzatılacağı |
| `KEYSTORE_PASSWORD` | `setup.sh` üretir | Sunucunun kendi anahtar depolarının parolası (TLS anahtarları, yedek anahtarlar, istemci güven listesi, host istemci sertifikaları). Hiçbir cihaza gitmez; eski kurulumlarda depolar açılışta bu parolaya geçirilir |
| `KEYSTORE_PASSWORD_PREVIOUS` | boş | Parolayı değiştirirken eskisi: sunucu açılışta depoları yeni parolaya geçirir, sonra silinir |
| `CLIENT_P12_PASSWORD` | demo `.env`: `changeit`; boş = parola pazarlığı yapmayan istemci reddedilir (üretim profili rastgele üretir) | Cihaza giden mTLS sertifika paketinin parolası; yalnızca 2.1 öncesi kütüphane sürümleri için. Güncel kütüphane her indirmede tek kullanımlık parola alır. Örnek uygulama elle kurulan P12'nin parolasını kullanıcıdan bir kez ister, dosyayı telefonun anahtar deposuyla şifreleyip düz kopyayı siler |
| `USER_AUTH_ATTESTATION` | `warn` | Ekran kilidiyle açılan dosyaların (`user_auth`) anahtarı için Google imzalı donanım belgesi (Android Key Attestation): `off` bakmaz; `warn` ilk anahtarı belgesiz de kabul eder, değiştirmek için cihazın sertifikası ya da token'ı **ve** geçerli belge ister; `enforce` her anahtarda belge ister. Emülatör yazılım belgesi üretir, `enforce`'ta reddedilir. Paket adı `ATTESTATION_PACKAGE_NAMES`, imza sertifikası `ATTESTATION_SIGNER_SHA256`: ikisi birden dolu değilse hiçbir belge sayılmaz (`warn` uyarır, `enforce` açılmaz) |
| `ATTESTATION_REQUIRE_VERIFIED_BOOT` | boş (= `true`; üretim `true` yazar) | `false`: kilidi açılmış (bootloader) ya da doğrulanmamış açılışlı test telefonunun belgesi de geçer |
| `ATTESTATION_REVOKED_SERIALS_FILE`, `ATTESTATION_STATUS_MAX_AGE_HOURS` | boş (üretim: `/data/attestation-status.json`, `48`) | Google'ın donanım belgesi iptal listesi (container içindeki yol) ve en fazla kaç saatlik olabileceği; eskiyse hiçbir belge geçmez. Dosya yoksa sunucu açılmaz. Aşağıya bak: [Donanım belgesi iptal listesi](#donanım-belgesi-iptal-listesi) |
| `ATTESTATION_MIN_PATCH_LEVEL` | boş | Bu tarihten eski güvenlik yamalı telefonun belgesi geçmez (`YYYYAA`, ör. `202401`) |

> ### ⚠️ `VAULT_AT_REST_PASSWORD` boş bırakılmamalı
>
> `at_rest` ve cihaza özel vault dosyaları diskte AES-256-GCM ile tutulur;
> anahtar bu değişkenden PBKDF2-SHA256 ile türetilir. Değişken boşsa sunucu
> açılmaz. `ALLOW_DEMO_SECRETS=true` ile boş bırakılırsa açılır, ama
> **kaynak kodundaki sabit demo anahtarını** kullanır ve log'a uyarı basar.
>
> O durumda dosyalar `pinvault.db` içinde şifreli *görünür*, ama anahtar
> kütüphanenin kaynağında herkese açık olduğu için veritabanını ele geçiren
> biri içeriği aynen çözebilir. Yani boşken bu şifreleme bir güvenlik sınırı
> değil, yalnızca bir etikettir. Cihaza özel mod da diskte aynı parolayı
> kullanır; telefona giderken ayrıca cihazın anahtarıyla şifrelenir.
>
> `setup.sh` bu yüzden rastgele bir parola üretir; demo parolasıyla yazılmış
> dosyalar sunucu ilk açıldığında yeni parolaya geçirilir. Parolayı
> değiştirirken eskisini `VAULT_AT_REST_PASSWORD_PREVIOUS`'a yaz, sunucuyu
> yeniden başlat, sonra sil. Hiçbir parolanın açmadığı bir dosya cihaza
> gönderilmez (sunucu hata verir ve açılışta log'a yazar); onu yeniden yükle.

### Kurulum sihirbazı

Dashboard → **Kurulum Sihirbazı**. Üç adım:

1. **Sunucu**: üretim için eksik olanları sıralar (yönetici anahtarları, iki kişi onayı, imzalayıcılar, donanım belgesi, cihaz bütünlüğü, demo parolaları…) ve her biri için `.env`'e yazılacak satırı verir. `.env`'i değiştirmez, hiçbir gizli değeri göstermez; satırları ekleyip `docker compose up -d` ile yeniden başlat.
2. **Uygulama**: Config API'yi, telefonun sunucuya ulaştığı adresi ve açılacak korumaları seç.
3. **Kod**: uygulamanın PinVault ayarı, Kotlin ya da Java, bu sunucunun pin'leri, imza anahtarları, istemci CA pin'i ve portlarıyla. Sertifika ya da imza anahtarı değişince sihirbazı yeniden çalıştır.

`client-config.sh` örnek uygulamanın `sample-host.properties` dosyasını yazmaya devam eder; sihirbaz kendi uygulaman içindir.

## Kalıcı veri

| Yol | İçerik |
|---|---|
| `data/db/pinvault.db` | SQLite; Flyway migration'ları açılışta otomatik uygulanır |
| `data/certs/demo-server.jks`, `demo-server.pins` | Sunucu TLS anahtarı ve pin'leri; ilk açılışta üretilir |
| `data/signing-key.pem` | Config imzalama anahtarı; `setup.sh` üretir, sunucu ilk açılışta `SIGNING_KEY_PASSWORD` ile şifreler (`ENCv1:`) |
| `data/certs/client-ca.jks` | Cihaz sertifikalarını (CSR ile kayıt ve yenileme) imzalayan istemci CA'sı; ilk açılışta üretilir. Pin'ini `client-config.sh` `host.clientCaPin` olarak yazar |
| `data/attestation-status.json` | Google'ın donanım belgesi iptal listesi (üretim profili; `fetch-attestation-status.sh` indirir) |
| `data/signing-key*.pem.<tarih>.bak` | `signing-keys.sh install`'ın üzerine yazmadan önce sakladığı eski imza anahtarı; gerekmiyorsa sil |

`data/` altındaki her şey git dışıdır (`.gitignore`; yalnızca iki `.gitkeep` izlenir).

### Mac'in IP'si değişirse

```bash
# .env içinde HOST_LAN_IP'yi güncelle (ya da satırı boşaltıp ./scripts/setup.sh)
docker compose down
rm data/certs/demo-server.jks data/certs/demo-server.pins   # yeni SAN ile yeniden üretilsin
docker compose up -d
./scripts/client-config.sh     # yeni IP ve pin'leri client'a gir
```

### Sunucu sertifikasına alan adı

Telefonlar sunucuya IP yerine bir adla (ör. `pinvault.example.com`) bağlanacaksa o ad sunucu sertifikasında yazılı olmalı; yoksa uygulama bağlantıyı ad denetiminde reddeder (pin doğru olsa bile).

**İlk kurulumda** (sunucu daha hiç açılmadıysa) adı baştan ver; sertifika ilk açılışta bu adla üretilir:

```bash
./scripts/setup.sh --public-host pinvault.example.com      # üretimde: --production … ile birlikte
docker compose up -d --build
./scripts/provision.sh        # IP'nin yanında bu ad için de pin kaydı
./scripts/client-config.sh --properties > ../sample-client/sample-host.properties   # host.ip = ad
```

**Çalışan bir kurulumda** ad, sertifikanın süresi aynı anahtarla uzatılarak eklenir; pin'ler değişmez:

1. `./scripts/setup.sh --public-host pinvault.example.com` (üretimde `--production` ile), sonra `docker compose up -d`. Ad henüz sertifikada değildir; yeniden başlatma yalnızca ayarı yükler.
2. Panel → Config API → Bootstrap sekmesi → **Süresini Uzat (aynı anahtar)** (iki kişi onayında ikinci yönetici Onaylar'dan onaylar), sonra `docker compose restart`. Yeni sertifika eski adlarla birlikte yeni adı da taşır; anahtar aynı kaldığı için dağıtılmış uygulamalar bağlanmaya devam eder. Kurtarma kapısının (`6656`, süresi dolan cihaz sertifikası burada yenilenir) sertifikası için ayrıca bir şey yapılmaz: sunucu açılışta adın eksik olduğunu görür ve onu yeni adla yeniden üretir. Uygulamalar kapıda sunucunun CA'sını pin'ler, o değişmez.
3. `./scripts/smoke-test.sh`: "SAN pinvault.example.com içeriyor" ve "kurtarma kapısı SAN pinvault.example.com içeriyor" satırlarını gör.
4. Uygulamanın adla bağlanması için `./scripts/client-config.sh --properties > …` ile `host.ip` olarak adı alan yeni bir APK derle. Pin'ler aynı; IP'yle bağlanan eski APK'lar da çalışmaya devam eder.

Sunucu sertifikayı kendisi üretmediyse (bir CA'dan yüklendiyse) panel süresini uzatmaz; adı taşıyan sertifikayı aynı anahtarla aldırıp **JKS Yükle** ile yükle. Başka adlar ya da IP'ler için `.env`'de `EXTRA_CERT_SANS=a.example.com,b.example.com` aynı yolla eklenir.

### Sıfırlama

```bash
docker compose down
rm -rf data/db/* data/certs/*
rm data/signing-key.pem && ./scripts/setup.sh   # imza anahtarını da yenilemek istersen
docker compose up -d
./scripts/client-config.sh
```

Signing key ya da sunucu sertifikasının anahtarı değişirse client'taki sabitler de değişmelidir; eski APK yeni host'a bağlanamaz. Sertifikanın aynı anahtarla uzatılması (sunucunun her yıl kendisi yaptığı) hiçbir şeyi değiştirmez.

**Yeni anahtar üretmek yerine yedek anahtara geçmek.** Sunucu sertifikayı üretirken bir de yedek anahtar üretip `data/certs/demo-server.backup.jks` dosyasında saklar; yedeğin pin'i APK'ya ikinci başlangıç pin'i olarak girer. Dashboard → Bootstrap Pin → "Yedek Anahtara Geç" ve ardından `docker compose restart`: sunucu artık yedek anahtarı sunar, eski APK bağlanmaya devam eder. Sunucu yeni bir yedek hazırlar; onu bir sonraki sürüme almak için `./scripts/client-config.sh` yeniden çalıştırılır. Hedef host'larda aynı düğme host detayında; telefonlar config yenilemeden bağlanmaya devam eder. Bu özellikten önce üretilmiş sertifikaların saklı yedeği yoktur: bir kez yeniden üretmek gerekir (sunucu sertifikası için bu bir kez daha APK güncellemesi demek). Yedek, asıl anahtarla aynı dizinde durur: `data/certs` başkasının eline geçtiyse yedeğe geçmek yetmez. Bunun için sunucuya hiç gelmeyen bir **çevrimdışı yedek** tutulur (`offline-keygen.sh tls`, panel → Bootstrap Pin → Çevrimdışı Yedekler → "Çevrimdışı Yedeğe Geç"); yoksa sertifika yeni anahtarla üretilir ve uygulama güncellenir. Sertifikanın bir yıllık süresini sunucu aynı anahtarla kendisi uzatır; elle: **Süresini Uzat (aynı anahtar)**. Ayrıntı: [SECURE_OPERATIONS.md](../SECURE_OPERATIONS.md).

---

## Sorun giderme

**`API_KEY bos. Once ./scripts/setup.sh calistir.`** Compose `.env`'de anahtar bulamadı. `./scripts/setup.sh` çalıştır.

**Port çakışması.** `lsof -iTCP:6650 -sTCP:LISTEN` ile süreci bul ya da `.env`'de portları değiştir.

**Healthcheck başarısız.** `docker compose logs -f pinvault-host`. İlk açılışta migration birkaç saniye sürer.

**Telefon bağlanamıyor.** Sırayla bak:
1. `./scripts/smoke-test.sh` içindeki SAN kontrolü PASS mı? Değilse yukarıdaki "IP değişirse" adımları.
2. Telefon aynı ağda mı, `https://<HOST_LAN_IP>:6651/health` açılıyor mu?
3. macOS güvenlik duvarı Docker'a gelen bağlantıya izin veriyor mu?

**Upstream değişikliği gelmiyor.** Git context'i cache'lenmiş olabilir: `docker compose build --no-cache && docker compose up -d`.

**Derleme `load metadata for docker.io/library/…` adımında `DeadlineExceeded` ile düşüyor.** Ağ sağlamsa (`curl -I https://registry-1.docker.io/v2/` hızlı dönüyorsa) sorun genellikle Docker Desktop'ın kimlik yardımcısıdır: `echo https://index.docker.io/v1/ | docker-credential-desktop get` yanıt vermiyorsa takılmıştır. Kalıcı çözüm Docker Desktop'ı yeniden başlatmak. Diğer container'ları durdurmadan geçmek için temel imajları kimlik yardımcısı olmadan bir kez çek; sonraki derlemeler onları yerelden çözer:

```bash
mkdir -p /tmp/docker-anon && echo '{"auths":{},"currentContext":"desktop-linux"}' > /tmp/docker-anon/config.json
ln -sf ~/.docker/contexts ~/.docker/cli-plugins /tmp/docker-anon/
DOCKER_CONFIG=/tmp/docker-anon docker pull gradle:8.7-jdk17
DOCKER_CONFIG=/tmp/docker-anon docker pull eclipse-temurin:17-jre-noble
```

## Komut özeti

```bash
docker compose up -d --build                 # başlat / yeniden derle
./scripts/preflight.sh                       # yükseltmeden önce: yeni sürüm bu veriyle açılır mı (aşağıda "Sürüm yükseltme")
docker compose logs -f pinvault-host         # log
docker compose ps                            # durum
./scripts/smoke-test.sh                      # doğrulama
./scripts/client-config.sh --properties      # client'ın sample-host.properties dosyası
./scripts/seed-vault.sh [--force]            # örnek uygulamanın vault dosyaları (gizliler sample-mtls'te)
./scripts/setup.sh --production …            # üretim profili (aşağıdaki "Üretim profili")
./scripts/offline-keygen.sh keys <ad>…       # BAŞKA makinede: çevrimdışı kurtarma/yedek anahtarı (parolayla şifreli)
./scripts/offline-keygen.sh tls <ad>…        # BAŞKA makinede: Config API sertifikasının çevrimdışı yedeği (<ad>.p12 + <ad>.pin)
./scripts/check-secrets.sh [--all]           # depoya anahtar girmesin (pre-commit kancası)
./scripts/env-override.sh set KEY=VALUE ...  # geçici sunucu ayarı (container yeniden oluşturulur)
./scripts/env-override.sh reset              # .env değerlerine dön
./scripts/export-server-key.sh               # TLS anahtarını PEM olarak dışa aktar (E2E'deki saldırgan proxy için)
./scripts/signing-keys.sh …                 # anahtar seti imzalama/yükleme; demo için yedek/kurtarma anahtarı
./scripts/signing-keys.sh normalize <anahtar> # başka biçimde yazılmış anahtarın standart biçimi
./scripts/add-admin.sh <ad> --apply         # kişisel yönetici anahtarı (ADMIN_KEYS)
./scripts/softhsm-init.sh [enable|show]      # PKCS#11 yolunu denemek için SoftHSM (gerçek HSM değil)
docker compose down                          # durdur
```

---

## İsteğe bağlı güvenlik katmanları

Demo profilinde hiçbiri açık değildir ve host eskisi gibi çalışır; her biri ayrı açılıp denenebilir. Aşağıdaki örnekler demo profili içindir (anahtarlar bu makinede, şifresiz üretilir). [Üretim profili](#üretim-profili) bunları kendisi açar ve çevrimdışı anahtarları bu makinede üretmez. Değişkenler `.env`'e yazılır (kalıcı) ya da `./scripts/env-override.sh set …` ile geçici denenir.

**Yedek imza anahtarı (uygulama güncellemesi gerektirmeden anahtar değiştirme).** Çevrimdışı bir anahtar üret, public key'ini APK'ya ikinci anahtar olarak göm. Sunucunun anahtarı kaybolur ya da çalınırsa sunucuyu yedek anahtarla başlatmak yeter:

```bash
./scripts/signing-keys.sh gen backup-1                  # offline-keys/backup-1.{pem,pub}
./scripts/client-config.sh --properties > …             # host.signingPublicKeys yedeği de içerir
# acil durumda:
./scripts/signing-keys.sh install backup-1 && docker compose restart pinvault-host
```

**İmzalama anahtarı seti (döndürme ve iptal).** Kurtarma anahtarı yalnızca "cihazlar artık şu imza anahtarlarına güvensin" listesini imzalar; çevrimdışı durur, sunucuya hiç gelmez. Uygulama kurtarma public key'ini gömer, sunucu `RECOVERY_PUBLIC_KEYS` ile yüklenen seti cihazın yapacağı gibi doğrular ve her config'le taşır. Çalınan bir anahtar, onu listelemeyen yeni bir setle bütün cihazlarda iptal olur:

```bash
./scripts/signing-keys.sh gen recovery-1                # APK'ya ve RECOVERY_PUBLIC_KEYS'e girer
./scripts/signing-keys.sh gen next
./scripts/signing-keys.sh install next next             # data/signing-key-next.pem
./scripts/env-override.sh set CONFIG_SIGNERS=local,local:next RECOVERY_PUBLIC_KEYS="$(cat offline-keys/recovery-1.pub)"
./scripts/signing-keys.sh keyset -v 1 -k next -s recovery-1 -o keyset-v1.json   # eski anahtar artık listede yok
./scripts/signing-keys.sh upload keyset-v1.json
```

Sunucu, etkin imzalayıcılarından yeterince anahtar içermeyen bir seti reddeder (aksi hâlde onu uygulayan her cihaz sonraki bütün config'leri reddederdi). Anahtar seti etkinken dashboard'daki "anahtarı yenile" kapanır; döndürme set üzerinden yapılır.

**P-384 anahtarlar ve uygulama kuşakları.** Hiçbir şey ayarlamazsan anahtarlar P-256 kalır. İstersen sunucu yeni anahtarı P-384 üretir ve betikler P-384 anahtar yapar; imza özeti SHA-256 olarak kalır, sahadaki her uygulama bunu doğrular:

```bash
./scripts/signing-keys.sh gen recovery-p384-1 --curve P-384       # çevrimdışı anahtar (üretimde: offline-keygen.sh keys … --curve P-384)
./scripts/env-override.sh set CONFIG_SIGNERS=local,local:next SIGNING_KEY_CURVE_NEXT=P-384   # sunucu ikinci anahtarı P-384 üretir
curl -s -H "X-API-Key: $API_KEY" localhost:6650/api/v1/signing/status | jq '.signers[] | {name, keyClass, digest}'
```

`SIGNING_KEY_CURVE` yalnızca anahtar **üretilirken** okunur (dosya yokken ve panelden "yeniden üret"te); var olan anahtara dokunmaz. Adlı imzalayıcı kendi değişkenini okur (`local:next` → `SIGNING_KEY_CURVE_NEXT`).

Uygulamanın yeni sürümü başka kurtarma anahtarı taşıyacaksa o sürüm sunucu için ayrı bir **kuşaktır**. Sunucu bir anahtar setini ancak sahadaki her kuşak kabul edecekse yayınlar; yalnızca eski kurtarma anahtarının imzaladığı seti yeni uygulamalar, onu taşıyan her config yanıtıyla birlikte reddederdi:

```bash
./scripts/env-override.sh set … RECOVERY_GENERATIONS="p384:$(cat offline-keys/recovery-p384-1.pub):1"
./scripts/signing-keys.sh keyset -v 2 -k server -s recovery-1 -a default-tls -o keyset-v2.json
./scripts/signing-keys.sh sign keyset-v2.json -s recovery-p384-1   # aynı sete ikinci kuşağın imzası eklenir
./scripts/signing-keys.sh upload keyset-v2.json
```

Adımların tamamı ve sırası: SECURE_OPERATIONS.md, "Leaving P-256: signing and recovery keys on P-384".

**HSM'de imzalama.** SoftHSM gerçek bir HSM değildir: PKCS#11 arayüzünü taklit eden bir yazılımdır, anahtarı yine sunucunun diskinde tutar ve yalnızca bu yolu donanımsız denemek içindir (üretim profilinde çalışmaz ve sayılmaz). `./scripts/softhsm-init.sh` imajdaki SoftHSM'de bir token hazırlar (128 bit rastgele PIN), `./scripts/softhsm-init.sh enable` sunucuyu `CONFIG_SIGNERS=pkcs11` ile açar: anahtar token'ın içinde üretilir, dışarı çıkarılamaz ve yalnızca imza için kullanılabilir (şifre çözme, anahtar sarma yok; `./scripts/softhsm-init.sh show` öznitelikleri gösterir: "Usage: sign", "never extractable"). Gerçek bir HSM'de yalnızca `PKCS11_LIBRARY` değişir. Bulut KMS ya da ayrı bir imza servisi için `CONFIG_SIGNERS=command` + `SIGNER_COMMAND` (stdin'den gelen baytları imzalayıp stdout'a imza basan komut) + `SIGNER_PUBLIC_KEY`; özet imzalayan KMS'ler için `SIGNER_INPUT=digest`. KMS'teki bir P-384 anahtar yalnız 48 baytlık özet alıyorsa `SIGNER_INPUT=digest-padded`: SHA-256 özetinin önüne sıfır eklenip 48 bayta tamamlanır, çıkan imza yayınlanmış her kütüphanenin doğruladığı SHA-256 imzasıdır. `CONFIG_SIGNATURE_CACHE=true` aynı içeriği bir kez, yayın anında imzalar; HSM/KMS'e her cihaz isteğinde gidilmez.

**m-of-n imza.** `CONFIG_SIGNERS=local,command` gibi iki imzalayıcı her config'e iki imza koyar; uygulama `requiredSignatures(2)` ile ikisini birden ister. Anahtarlar farklı kişilerde ya da sistemlerde durdukça ne tek bir yönetici ne de bu sunucunun kendisi tek başına pin yayımlayabilir.

**Kişisel yönetici anahtarları, denetim kaydı, bildirim.** `./scripts/add-admin.sh alice --apply` bir anahtar üretir ve `.env`'deki `ADMIN_KEYS`'e yalnızca SHA-256'sını yazar. Denetim kaydı (dashboard → Denetim Kaydı) her yönetim değişikliğini kimin yaptığıyla ve pin farkıyla tutar; kayıtlar silinemez ve hash zinciriyle bağlıdır ("Zinciri doğrula"). `NOTIFY_WEBHOOK_URL` güvenlik olaylarını anında bir webhook'a (Slack uyumlu) gönderir; `NOTIFY_WEBHOOK_SECRET` ile her istek `X-PinVault-Timestamp` (Unix saniye) ve `X-PinVault-Signature: sha256=<HMAC-SHA256("<zaman damgası>.<gövde>")>` taşır; alıcı imzayı zaman damgasıyla birlikte doğrulamalı ve birkaç dakikadan eski bildirimleri reddetmeli (yakalanan bir bildirim yeniden gönderilemesin). Yalnızca gövdeyi imzalayan eski alıcılar bu sürümle doğrulayamaz.

**İki kişi onayı.** `PIN_CHANGE_APPROVALS=2`: pin, force, sertifika ve imza anahtarı değişiklikleri hemen uygulanmaz; başka bir yönetici dashboard'daki "Onaylar" bölümünden onaylayınca uygulanır. Kimse kendi isteğini onaylayamaz, paylaşılan `API_KEY` onay veremez. Bu modda cihazlara açık Config API portları pin yazmalarını reddeder.

**Canlı sertifika kontrolü.** `PIN_LIVE_CHECK=enforce`: yeni ya da değişen bir pin seti, host'un şu an sunduğu sertifikayı telefonun kabul edeceği bir pin içermiyorsa (sertifikanın kendi pin'i ya da sertifikanın gerçekten bağlandığı CA'nın pin'i; yazım hatası, yanlış host) kaydedilmez; `warn` kaydeder ama uyarır. Sunucunun doğrudan çözemediği adlar için `LIVE_CHECK_HOST_MAP="mock-tls.sample=127.0.0.1:8443"`. Bu eşleme yalnızca `.env`de yazılır, panelden değişmez; eşlenen adres bu makinede ya da yerel ağda olabilir (`FETCH_ALLOW_PRIVATE_TARGETS` gerekmez). `setup.sh --production` host'un kendi IP'sini böyle eşler. Acil durumda gerekçe yazılarak yine de kaydedilebilir; gerekçe denetim kaydına düşer.

---

## Üretim profili

Demo profili her güvenlik katmanını kapalı bırakır ve yalnızca denemek içindir. Üretim profili onları açılmış olarak kurar ve kurallara uymayan bir kurulumu **başlatmaz**. Üç şey demo profilinden temelden farklıdır:

1. **Çevrimdışı özel anahtarlar bu makinede üretilmez ve bu makineye hiç gelmez.** Kurtarma ve yedek imza anahtarları, sunucunun imza anahtarı çalındığında onu iptal eden anahtarlardır; sunucuda dururlarsa sunucuyu ele geçiren hepsini birden alır. Başka bir makinede üretilir, buraya yalnızca public yarıları verilir.
2. **Tek imzalayıcı kabul edilmez.** En az iki imzalayıcı ve en az biri sunucunun diskinde düz dosya olmayan (HSM ya da KMS); uygulama her config'te en az 2 imza ister.
3. **Demo kurulumunun üstüne kurulmaz.** Demo `.env`'i, imza anahtarı, sunucu sertifikası ve veritabanı (açık kayıt ayarı dahil) üretime taşınmaz.

### Adım adım

**1. Başka bir makinede (internete kapalı): çevrimdışı anahtarlar.** Yalnızca `scripts/offline-keygen.sh` dosyasını kopyala; `openssl`'den başka bir şeye ihtiyacı yok.

```bash
./offline-keygen.sh keys recovery-1 backup-1    # parola sorar; özel yarılar şifreli yazılır
./offline-keygen.sh tls config-yedek-1          # Config API sertifikasının çevrimdışı yedeği; pin'i panele ve uygulamaya girer
```

Ekrana yazdığı iki `public key` satırını ve `config-yedek-1` için yazdığı `pin` satırını not al. `*.pem` dosyaları o makinede (iki ayrı yerde yedekli) kalır; sunucuya, e-postaya, depoya konmaz.

**2. Her yönetici kendi makinesinde: kişisel anahtar.**

```bash
./offline-keygen.sh admin ayse      # anahtarı bir kez gösterir; sunucuya verilecek olan: ayse:<sha256>
```

**3. Uygulamanın yayın imzası.** Telefona kurulan son dosyanın imza sertifikasının SHA-256'sı ([sample-client → Yayın derlemesi](../sample-client/README.md#yayın-derlemesi)).

**4. Sunucuda: kurulum.** İmzalayıcıların ayarları (`PKCS11_LIBRARY`, `PKCS11_PIN`, `SIGNER_COMMAND`, `SIGNER_PUBLIC_KEY`) ortam değişkeni olarak ya da önceden `.env`'e yazılarak verilir; PIN komut satırına yazılmaz.

```bash
docker compose down                       # çalışan bir demo varsa
export SIGNER_COMMAND='…KMS imza komutu…' SIGNER_PUBLIC_KEY='<KMS anahtarının public yarısı>'
export PKCS11_LIBRARY=/yol/hsm-pkcs11.so PKCS11_PIN='…'
./scripts/setup.sh --production --fresh \
    --server-ref <demo-server'ın 40 haneli commit SHA'sı> \
    --signers pkcs11,command \
    --recovery-public-key <recovery-1 public key> \
    --backup-public-key <backup-1 public key> \
    --admins ayse:<sha256>,mehmet:<sha256> \
    --attestation-signer <yayın imza sertifikasının SHA-256'sı>
docker compose up -d --build
ADMIN_KEY=<kişisel anahtar> ./scripts/provision.sh    # yazmalar onaya düşer: başka yönetici onaylar (dashboard → Onaylar), sonra bu satır yeniden çalıştırılır
./scripts/smoke-test.sh
./scripts/client-config.sh --properties > ../sample-client/sample-host.properties
```

`--fresh` yalnızca demo kurulumunun üstüne kurarken gerekir: eski `.env`, `data/` ve `offline-keys/` zaman damgalı bir dizine (`backup-before-production-<tarih>/`) taşınır ve kurulum boş veriyle başlar. O dizinde demo'nun gizli değerleri vardır; ihtiyacın kalmayınca sil. Boş bir dizinde `--fresh` gerekmez. Betik tekrar çalıştırılabilir; eksik bir değerde ne gerektiğini söyleyip durur.

### `setup.sh --production` neyi reddeder

| Durum | Neden |
|---|---|
| Demo `.env` ya da dolu `data/` var ve `--fresh` verilmemiş | Demo anahtarları ve ayarları üretime taşınırdı |
| Bu dizinde çevrimdışı özel anahtar dosyası var (`offline-keys/` altında public yarı dışında bir dosya; `recovery*.pem`, `backup*.pem` …) | Bu anahtarlar sunucuda durmamalı |
| `PINVAULT_REF` bir dal ya da etiket adı (`main`, `v2.1.1`) | Aynı ad zamanla başka bir kodu gösterebilir; 40 haneli commit SHA'sı ya da `--server-src <yerel dizin>` gerekir |
| Tek imzalayıcı, ya da hepsi `local` (diskteki dosya); SoftHSM sayılmaz | Sunucuyu ele geçiren tek başına pin yayımlayabilirdi |
| Kurtarma anahtarının public yarısı yok ya da geçerli bir EC P-256 anahtarı değil | Çalınan bir imza anahtarı iptal edilemezdi |
| Yedek imza anahtarının public yarısı yok | Uygulama 2 imza ister; bir imzalayıcı kaybolunca bütün telefonlar dururdu (release derlemesi de yedeksiz değerlerle derlenmez) |
| `SIGNER_COMMAND` ya da `--server-src` içinde `$( )` ya da `` ` `` var | `.env` kabukla okunurken komut çalışırdı |
| İkiden az yönetici | İki kişi onayı çalışmaz |
| `ATTESTATION_SIGNER_SHA256` yok ya da biçimi yanlış | Herhangi bir uygulama herhangi bir cihaz adına geçerli belge üretebilirdi |

`data/proxy` (uçtan uca testlerin dışa aktardığı sunucu TLS özel anahtarı) varsa silinir.

**Yalnızca değerlendirme için** tek imzalayıcıyla kurmak mümkündür: `--evaluation-single-signer-NOT-FOR-PRODUCTION`. Betik ve `client-config.sh` her çalıştığında bu kurulumun **üretim olmadığını** yazar; uygulama 1 imza ister. Gerçek kullanıcıya açılmaz.

### Ne kurulur

| Ne | Nasıl |
|---|---|
| İmzalayıcılar | `CONFIG_SIGNERS` (en az iki, en az biri `pkcs11` ya da `command`); `CLIENT_REQUIRED_SIGNATURES=2`. `local` varsa `data/signing-key.pem` üretilir ve `SIGNING_KEY_PASSWORD` ile diskte şifrelenir |
| Kurtarma ve yedek anahtarı | Yalnızca public yarıları: `RECOVERY_PUBLIC_KEYS` (sunucu anahtar setini bununla doğrular), `BACKUP_PUBLIC_KEYS` (yalnızca uygulamaya gömülür) |
| Kişisel yöneticiler, iki kişi onayı | `ADMIN_KEYS` (yalnızca SHA-256'lar), `PIN_CHANGE_APPROVALS=2`: pin, force, sertifika ve imza anahtarı değişikliği başka bir yöneticinin onayıyla uygulanır; paylaşılan `API_KEY` onay veremez |
| Canlı sertifika kontrolü | `PIN_LIVE_CHECK=enforce`; host'un kendi IP'si için `LIVE_CHECK_HOST_MAP` |
| Kayıt | `ENROLLMENT_MODE=token`, `ENROLLMENT_ATTESTATION=enforce`, `ENROLLMENT_P12=off`; her token cihaza bağlıysa `DEVICE_ID_BINDING=proven` |
| Ekran kilidiyle açılan dosyalar | `USER_AUTH_ATTESTATION=enforce`, `ATTESTATION_PACKAGE_NAMES`, `ATTESTATION_SIGNER_SHA256`, `USER_AUTH_REQUIRE_PER_USE=true` (emülatörle denenmez) |
| Donanım belgesi | `ATTESTATION_REQUIRE_VERIFIED_BOOT=true`; Google'ın iptal listesi `data/attestation-status.json` (ilk kopyayı `setup.sh` indirir, sonrası cron), `ATTESTATION_STATUS_MAX_AGE_HOURS=48` |
| Sunucu kaynağı | Sabit commit ya da yerel dizin; Dockerfile'daki temel imajlar özetleriyle (digest) sabit |
| Ağ | Yönetim portları (6650, 6655) yalnızca `127.0.0.1`; mock host portları yayımlanmaz; cihaz portları (6651, 6652, 6656) açık |
| Container | `no-new-privileges`, Linux yetkileri düşürülmüş, kök dosya sistemi salt okunur, bellek ve süreç sınırı (`docker-compose.production.yml`) |
| Test anahtarları | `ALLOW_TEST_HOOKS` ve `ALLOW_ANONYMOUS_ADMIN` sabit `false`; `env-override.sh`, `softhsm-init.sh` ve `export-server-key.sh` bu profilde çalışmaz; `signing-keys.sh install` yalnızca `--emergency` ile |
| Sabit ayarlar | `docker-compose.production.yml` iki kişi onayını (`2`), canlı sertifika kontrolünü ve iki donanım belgesi ayarını (`enforce`), `ENROLLMENT_P12=off` ve `USER_AUTH_REQUIRE_PER_USE=true`'yu sabitler: `.env`'den gevşetilemez |
| Parolalar | `API_KEY`, `KEYSTORE_PASSWORD`, `VAULT_AT_REST_PASSWORD`, `SIGNING_KEY_PASSWORD`, `CLIENT_P12_PASSWORD` rastgele üretilir (`.env`, 0600) |

Sunucunun kendisi de her açılışta kontrol eder (`entrypoint.sh`); `.env` kurulumdan sonra elle değiştirilse bile şu durumlarda container başlamaz ve nedenini log'a yazar (`docker compose logs pinvault-host`):

- `/data` altında çevrimdışı özel anahtar ya da `data/proxy` var,
- test anahtarları açık, kayıt modu `token` değil ya da parolalardan biri boş,
- iki kişi onayı, canlı sertifika kontrolü ya da donanım belgesi ayarları yukarıdaki üretim değerlerinde değil,
- ikiden az kişisel yönetici var (`ADMIN_KEYS` ve `ADMIN_KEYS_FILE` birlikte sayılır) ya da `RECOVERY_PUBLIC_KEYS` boş,
- ikiden az imzalayıcı var ya da hiçbiri sunucunun diski dışında değil (SoftHSM sayılmaz). Değerlendirme kurulumu (`SAMPLE_EVALUATION=single-signer`) açılır ama her açılışta "ÜRETİM DEĞİLDİR" yazar,
- sunucu kaynağı sabit değil (`PINVAULT_REF` 40 haneli SHA değil ve `PINVAULT_SERVER_SRC` boş) ya da imajın derlendiği kaynak (`PINVAULT_SERVER_CONTEXT`) bu ikisiyle tutmuyor (`.env` elle değiştirilip `setup.sh --production` yeniden çalıştırılmamış),
- `ATTESTATION_REVOKED_SERIALS_FILE` dolu ama dosya yok.

`smoke-test.sh` aynı değerleri çalışan container'dan okuyup denetler, iptal listesinin yaşını da gösterir.

> `ENROLLMENT_ATTESTATION`, `ENROLLMENT_P12` ve `USER_AUTH_REQUIRE_PER_USE` sunucuya eklenmekte olan ayarlardır. Bu adları tanımayan bir sunucu sürümü onları sessizce yok sayar. Derlediğin commit'in notlarında geçtiklerini ve açılış log'unda etkin göründüklerini doğrula; geçmiyorlarsa bu üç koruma o sürümde yoktur.

### HSM ve KMS imzalayıcıları

- `pkcs11`: `PKCS11_LIBRARY`, HSM üreticisinin PKCS#11 kitaplığının **container içindeki** yoludur; kitaplığı imaja eklemen (Dockerfile) ve gerekiyorsa aygıtı container'a tanıtman gerekir. `PKCS11_PIN` `.env`'de durur.
- `command`: `SIGNER_COMMAND` stdin'den gelen baytları imzalayıp stdout'a imza basan komuttur (KMS istemcisi imajda olmalı, kimlik bilgisi container'a güvenli bir yoldan verilmeli); `SIGNER_PUBLIC_KEY` o anahtarın public yarısı; özet imzalayan KMS'ler için `SIGNER_INPUT=digest`.
- Kök dosya sistemi salt okunur olduğu için bu araçların yazdığı yerler `/tmp` ya da `/data` altında olmalı.
- **SoftHSM bir HSM değildir.** `softhsm-init.sh` yalnızca sunucunun PKCS#11 yolunu donanımsız denemek içindir: anahtar yine sunucunun diskinde, PIN'i de aynı makinededir. Üretim profili onu saymaz.

### İşletim

- Ayar değişikliği `.env`'de yapılır ve `docker compose up -d` ile uygulanır. `.env`'i kimin değiştirebildiği, sunucuyu kimin yönetebildiği demektir.
- Değişiklikler kişisel anahtarla yapılır; ikinci bir yönetici dashboard'daki **Onaylar** bölümünden onaylar. Bir pin seti host'un o an sunduğu sertifikayı tutmuyorsa kaydedilmez. `PIN_LIVE_CHECK_ALLOW_OVERRIDE` boş ya da `true` iken böyle bir set gerekçe yazılarak (`liveCheckOverride=<gerekçe>`) yine de yayımlanabilir: gerekçe denetim kaydına düşer, istek yine ikinci yöneticinin onayından geçer. Üretim örneği (`.env.production.example`) bu yolu `PIN_LIVE_CHECK_ALLOW_OVERRIDE=false` ile kapatır; daha önce oluşturulmuş bir `.env`'e bu satır elle yazılır. Kapalıyken sunucunun kendi kurduğu bir host sertifikasının (üretilen, yüklenen ya da yenilenen) pinleri, host o sertifikayı sunmaya başlamadan yayımlanamaz; host'tan canlı okunan pinler etkilenmez.
- Dashboard'a uzaktan erişim: VPN ya da `ssh -L 6655:127.0.0.1:6655 kullanici@sunucu`, sonra `https://localhost:6655`.
- **İmza anahtarı değiştirmek ya da çalınan birini iptal etmek:** çevrimdışı makinede kurtarma anahtarıyla bir anahtar seti imzalanır (`signing-keys.sh keyset -v N -k <public key'ler> -s /yol/recovery-1.pem -o keyset-vN.json`; openssl parolayı sorar), dosya sunucuya getirilir ve `ADMIN_KEY=… ./scripts/signing-keys.sh upload keyset-vN.json` ile yüklenir. Sunucuya gelen yalnızca imzalı settir.
- **Bir imzalayıcı kaybolursa:** yedek anahtarın public yarısı uygulamada zaten güvenilen anahtarlar arasındadır. Yedek anahtar yeni imzalayıcı olarak devreye alınır (tercihen HSM/KMS'e aktarılarak); son çare olarak `signing-keys.sh install --emergency /takili-disk/backup-1.pem` onu sunucunun yerel imzalayıcısı yapar (`--emergency` olmadan üretim profilinde çalışmaz; yerindeki anahtarın kopyası `data/signing-key.pem.<tarih>.bak` olarak kalır). O andan sonra o anahtar artık çevrimdışı değildir: yeni bir yedek üretip bir anahtar setiyle duyur.
- Yedekle: `data/` (veritabanı, sunucu ve istemci CA anahtarları) ve `.env`. İkisi de gizlidir.
- **Sürüm yükseltme:** yeni sürümü çek (`git pull`), `./scripts/preflight.sh` çalıştır. Betik yeni imajı derler ve açılışı verinin bir kopyası üzerinde koşturur; çalışan container'a ve verinin kendisine dokunmaz. `FAIL` satırları açılışın reddedeceği bir ayarı ya da güncellenen uygulamaların reddedeceği yayınlanmış bir anahtar setini söyler (başka biçimde yazılmış bir anahtarın standart biçimi de yazılır); hepsi düzelince `docker compose up -d --build`. Ayrıntı: SECURE_OPERATIONS.md "Upgrading the server".
- **Uygulama birden çok imza istiyorsa** (`requiredSignatures(2)` …): `.env`'e `APP_REQUIRED_SIGNATURES=2` yaz. Sunucu bu uygulamaların reddedeceği bir anahtar setini (daha az anahtar ya da imzalayıcı listeleyen) yayınlamaz.
- **Ortam değişkenleri `docker` grubuna açıktır.** `.env`'deki parolalar, `API_KEY`, `PKCS11_PIN` container'a ortam değişkeni olarak geçer; makinede `docker inspect pinvault-host` çalıştırabilen herkes (root ve `docker` grubundaki her kullanıcı) hepsini düz metin görür. `docker` grubu root yetkisi demektir: oraya yalnızca sunucuyu yönetenleri ekle. Sonraki adım olarak gizli değerler dosyadan okunmalı (`*_FILE` değişkenleri ya da Docker/Compose secrets); sunucu şu an bunu yalnızca `ADMIN_KEYS_FILE` için destekler.

### Donanım belgesi iptal listesi

Google, ele geçirildiği ya da sızdığı anlaşılan donanım belgesi anahtarlarını herkese açık bir listede iptal eder. Sunucu internete çıkmaz; listeyi `ATTESTATION_REVOKED_SERIALS_FILE`'ın gösterdiği dosyadan okur (üretim: `/data/attestation-status.json`, host'ta `data/attestation-status.json`) ve dosya değişince kendiliğinden yeniden okur. Dosya yoksa sunucu açılmaz; `ATTESTATION_STATUS_MAX_AGE_HOURS=48` olduğu için liste 48 saatten eskiyse hiçbir belge geçmez (o arada iptal edilen bir telefon fark edilmeden geçerdi).

`setup.sh --production` ilk kopyayı indirir. Listeyi güncel tutmak için betiği cron'a koy (6 saatte bir):

```bash
./scripts/fetch-attestation-status.sh        # elle bir kez
crontab -e
# 0 */6 * * *  cd /yol/sample-host && PATH=/usr/local/bin:/usr/bin:/bin ./scripts/fetch-attestation-status.sh 2>&1 | logger -t pinvault-attestation
```

Betik listeyi önce geçici bir dosyaya indirir, gerçekten iptal listesi olduğuna bakar ve tek adımda eskisinin yerine koyar; indirme başarısızsa eski dosya kalır. Linux'ta `data/` servis kullanıcısına aittir: betik o zaman dosyayı çalışan container'ın içinden, o kullanıcıyla yazar. `smoke-test.sh` listenin kaç saatlik olduğunu gösterir.

### Bu profil neyi çözmez

- Sunucu self-signed sertifika ve SQLite kullanır; tek makinedir.
- `local` imzalayıcı seçildiyse anahtarlardan biri hâlâ sunucunun diskindedir (şifreli; parolası aynı makinedeki `.env`'de). İkinci imza olmadan işe yaramaz, ama en sağlamı iki imzalayıcının da sunucu dışında olmasıdır (`pkcs11,command`).
- Sunucu, cihaza özel şifrelenen dosyaların içeriğini görür.
- Uygulama, sertifikası herkesin güvendiği bir CA'dan olan hedefler için `requireCaTrust` ister (`target.requireCaTrust`): imza anahtarları çalınsa bile o hedef için sahte sertifika pinlenemez. `client-config.sh` hedefin zincirini doğrulamadan pin almaz; kurum içi CA'lı hedef için `--target-private-ca` gerekir ve release derlemesi o değerle derlenmez.

## Üretim için

Bu host bir örnektir. [Üretim profili](#üretim-profili) örneğin sağlayabildiği en sıkı kurulumu yapar; gerçek bir ürün ayrıca:

- Yönetim panelini başka makinelerden açacaksa önüne TLS'i gerçek bir CA sertifikasıyla sonlandıran bir reverse proxy koyar (`ADMIN_ALLOWED_ORIGINS`, `TRUSTED_PROXIES`; erişim IP, VPN ya da SSO ile sınırlı). Cihaz portları (6651, 6652, 6656) bunun dışındadır: uygulama oraya sunucunun kendi sertifikasını pinleyerek bağlanır ve mTLS'te cihazın kimliği TLS oturumundan okunur, bu yüzden önlerindeki her cihaz trafiği çözmeden geçirir (TCP passthrough). CA imzalı sertifika orada güvenliği artırmaz.
- İki imzalayıcıyı da sunucunun dışında tutar (`CONFIG_SIGNERS=pkcs11,command`).
- `.env`'deki gizli değerleri (API anahtarı, parolalar, HSM PIN'i) bir secret yöneticisinden verir.
- `VAULT_AT_REST_PASSWORD`'ü bir KMS'ten alır.
- SQLite yerine PostgreSQL gibi bir veritabanı kullanır.
- Güvenlik olaylarını bir kanala düşürür (`NOTIFY_WEBHOOK_URL`) ve denetim kaydını izler.

### Container kullanıcısı

Sunucu root olarak çalışmaz. demo-server'ın kendi imajı uid 10001 ile çalışır; bu dizinin imajı aynı kullanıcıyı (`pinvault`, uid/gid 10001) kendisi oluşturur ve `entrypoint.sh` kısa bir root adımıyla `data/` bağlamasının sahipliğini ona verip yetkileri bırakır (`setpriv`). Bu yüzden `data/`'yı elle `chown` etmek gerekmez, ne macOS'ta ne Linux'ta.

- **macOS (Docker Desktop):** dosyalar host'ta senin kullanıcına ait görünmeye devam eder; betikler ve uçtan uca testler `data/` altını doğrudan okur.
- **Linux:** `data/` ilk açılıştan sonra host'ta uid 10001'e ait olur ve yalnızca ona açıktır (`umask 077`). Betikler herkese açık pin dosyasını okuyamazsa container'ın içinden okur (`docker compose exec -u 10001:10001 …`). Dosyaları kendi kullanıcınla okumak istersen `.env`'e `PINVAULT_UID=$(id -u)` ve `PINVAULT_GID=$(id -g)` yaz ve `docker compose up -d`: entrypoint sahipliği o kullanıcıya verir ve sunucuyu onunla çalıştırır (root, yani 0, kabul edilmez).
- `data/`'yı taşırken ya da silerken Linux'ta `sudo` gerekebilir (`setup.sh --production --fresh` bunu söyler).

### Temel imajlar

`Dockerfile`'daki iki temel imaj (`gradle:8.7-jdk17`, `eclipse-temurin:17-jre-noble`) özetleriyle (`@sha256:…`) sabittir: etiket Hub'da başka bir imaja taşınsa da derleme değişmez. Özetler bu deponun derlendiği makinedeki imajlardan alındı (`docker image inspect --format '{{index .RepoDigests 0}}' <imaj>`). Güncellemek için yeni imajı çek, gözden geçir, aynı komutla özetini al ve Dockerfile'daki iki satırı değiştir.

### Depoya anahtar girmesin

Bu depo herkese açık bir depoya yansır. Kök `.gitignore` anahtar depolarını, PEM dosyalarını, veritabanlarını, `.env` dosyalarını ve `demo-server/data/` dizinini dışarıda tutar; `scripts/check-secrets.sh` ikinci engeldir:

```bash
./sample-host/scripts/check-secrets.sh          # commit'e eklenmiş dosyalar
./sample-host/scripts/check-secrets.sh --all    # izlenen bütün dosyalar (CI)
# pre-commit kancası (depo kökünde, bir kez):
printf '#!/bin/sh\nexec sample-host/scripts/check-secrets.sh\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

Adıyla ya da içeriğiyle anahtar gibi görünen bir dosya commit'e girmeye çalışırsa commit durur. Serbest biçimli gizli değerleri (token, API anahtarı) aramaz; onlar için gitleaks gibi bir tarayıcı ekle.

## Yapı

```
.
├── Dockerfile                     # iki aşama: gradle build + JRE runtime; temel imajlar özetle sabit
├── docker-compose.yml             # demo profili: tek servis, port, volume, build context seçimi
├── docker-compose.production.yml  # üretim profili: demo dosyasının üstüne biner (portlar, sıkılaştırma)
├── entrypoint.sh                  # dosya izinleri, üretim açılış kontrolleri, yetkileri bırakma
├── .env.example                   # ayar şablonu, demo profili (.env git'e girmez)
├── .env.production.example        # ayar şablonu, üretim profili (setup.sh --production)
├── scripts/
│   ├── setup.sh             # .env + API_KEY + HOST_LAN_IP + signing key (--production: üretim profili)
│   ├── offline-keygen.sh    # BAŞKA makinede: çevrimdışı kurtarma/yedek anahtarı, kişisel yönetici anahtarı, Config API sertifikası yedeği
│   ├── provision.sh         # mTLS Config API, host'un kendi pin kaydı, (demo) mock host'lar
│   ├── seed-vault.sh        # örnek uygulamanın vault dosyaları, beklediği politikalarla
│   ├── generate-signing-key.sh
│   ├── smoke-test.sh        # sağlık, imza, sertifika, yetki, port ve rapor ucu kontrolleri
│   ├── fetch-attestation-status.sh # Google'ın donanım belgesi iptal listesi (üretim; cron)
│   ├── client-config.sh     # Android client değerleri (--properties ile dosya); hedef pin'ini doğrulayarak alır
│   ├── signing-keys.sh      # anahtar seti imzalama ve yükleme; demo için yedek/kurtarma anahtarı
│   ├── add-admin.sh         # kişisel yönetici anahtarı (demo; üretimde offline-keygen.sh admin)
│   ├── softhsm-init.sh      # PKCS#11 yolunu denemek için SoftHSM (gerçek HSM değil; yalnızca demo)
│   ├── env-override.sh      # geçici ortam değişkeni değişikliği ve geri alma (yalnızca demo)
│   ├── export-server-key.sh # TLS anahtar/sertifikasını PEM olarak dışa aktarır (yalnızca demo, E2E için)
│   ├── check-secrets.sh     # depoya anahtar girmesini engelleyen denetim (pre-commit)
│   └── lib.sh               # betiklerin ortak yardımcıları
├── offline-keys/            # yalnızca demo ve testler (signing-keys.sh gen); üretimde bu makinede YOKTUR
└── data/                    # kalıcı çalışma verisi (git'e girmez)
```
