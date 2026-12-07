# Alamofire ve Kingfisher, PinVault ile

PinVault'un kendisi üçüncü taraf bir kütüphaneye bağlı değil. Alamofire ya da
Kingfisher kullanan bir uygulama, bu klasördeki dosyayı kendi projesine
kopyalar:

- `Sources/PinVaultAlamofire/PinVaultAlamofire.swift`: her TLS el sıkışmasını
  `PinVault.shared.evaluateServerTrust` ile karara bağlayan `Session` ve sunucu
  sertifikası değişince yapılandırmayı bir kez yenileyip isteği tekrarlayan
  `RequestInterceptor`.
- `Sources/PinVaultKingfisher/PinVaultKingfisher.swift`: Kingfisher'ın
  indiricisi için aynı karar ve aynı tek tekrar.

Kullanım ve sınırlar (istemci sertifikası yok, açık bağlantılar yeniden
denetlenmez, Alamofire port vermez): [pinvault-ios/README.md](../../pinvault-ios/README.md#which-networking-libraries-are-pinned).

## Testler

`Tests/NetworkLibrariesTests` demo-server'a karşı simülatörde çalışır: pinli
port yanıt verir, öbür portun sertifikası reddedilir, sunucu host'a yeni
sertifika verince (`regenerate-cert`) bir sonraki istek kendiliğinden toparlanır.
Test, çalıştığı sunucudaki o host'un sertifikasını değiştirir.

Simülatörün Keychain'i yalnızca imzalı bir uygulamanın içinde çalışır; bu yüzden
testler `project.yml`'deki küçük uygulamanın içinde koşar (SwiftPM'in kendi test
koşucusu -34018 alır):

```sh
xcodegen generate
TEST_RUNNER_PINVAULT_HOST=<Mac'in LAN adresi> xcodebuild test \
  -project NetworkLibrariesDemo.xcodeproj -scheme NetworkLibrariesDemo \
  -destination 'platform=iOS Simulator,id=<udid>'
```

`PINVAULT_HOST` verilmezse testler atlanır. Portlar: `PINVAULT_PINNED_PORT`
(varsayılan 8444), `PINVAULT_UNPINNED_PORT` (8443), yönetim anahtarı
`PINVAULT_API_KEY` (`admin-key-123`); hepsi `TEST_RUNNER_` önekiyle verilir.
