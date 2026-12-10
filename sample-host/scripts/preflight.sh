#!/usr/bin/env bash
# Yükseltmeden önce: bu klasördeki (yeni) sunucu kodundan imajı derler ve ŞU
# ANKİ verinin bir KOPYASI üzerinde sunucunun açılış kontrollerini çalıştırır.
# Port dinlenmez, çalışan container durmaz, verinin kendisine dokunulmaz.
#
#   git pull                       # yeni sürüm
#   ./scripts/preflight.sh         # hazır mı?
#   docker compose up -d --build   # hazırsa yükselt
#
# Ne bakar: yeni sürüm bu ayarlarla ve bu veriyle açılır mı (imza ve kurtarma
# anahtarlarının biçimi, harici imzalayıcının imzası, CA dosyaları, panelde
# kayıtlı ayarlar, veritabanı geçişleri); açılış bir anahtar ya da CA üretecek
# mi; istemci güven deposu başka bir CA'ya mı dönecek; yayınlanmış imza anahtarı
# setini yeni kütüphanedeki uygulamalar reddeder mi. Çıkış kodu 0 = hazır,
# 1 = hazır değil (FAIL satırları ne yapılacağını söyler).
#
# Kopya /data/.preflight/pinvault-preflight-<kullanıcı>/ (yalnız sunucu kullanıcısının,
# 0700) altında geçici bir klasöre alınır (container'ın /tmp'si küçük olabilir) ve iş
# bitince silinir; yarıda kesilen bir kontrolün bıraktığını bir sonraki siler. Harici (command) imzalayıcıya her
# açılıştaki gibi bir imza isteği gider; HSM'de anahtar üretilmez.
#
# Not: `docker compose build` imajı yeniler; çalışan container eski imajla devam
# eder. Kontrol FAIL verirse düzeltmeden `docker compose up -d` çalıştırmayın.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

# .env burada yüklenmez: compose onu kendisi okur ve kabukta verilen değeri
# (RECOVERY_PUBLIC_KEYS=… ./scripts/preflight.sh) .env'dekine tercih eder;
# load_env ise kabuktaki değerin üzerine .env'dekini yazardı.

echo "Yeni imaj derleniyor (çalışan container olduğu gibi kalır)..."
docker compose build pinvault-host
echo
docker compose run --rm --no-deps -T -e PREFLIGHT_WORK_DIR=/data/.preflight \
    pinvault-host /usr/local/bin/pinvault-demo-server --preflight
