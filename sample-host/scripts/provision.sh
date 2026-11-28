#!/usr/bin/env bash
# sample-host'u örnek uygulamanın bütün ekranları için hazırlar.
# Container çalışırken çalıştırılır; tekrar çalıştırmak güvenlidir, yalnızca
# eksik olanı ekler:
#
#   1. mTLS Config API: container :8092, dışarıda HOST_MTLS_PORT (varsayılan 6652).
#      İstemci sertifikası olmadan TLS el sıkışmasını kabul etmez.
#   2. Varsayılan Config API'de host'un kendi LAN IP'si ve (PUBLIC_HOST doluysa)
#      telefonların bağlandığı ad için pin kaydı. Uygulama bu adrese pinli bağlanır.
#
# Üretim profilinde (iki kişi onayı) yazmalar onaya düşer: betik onay numaralarını
# söyler; onaylandıktan sonra yeniden çalıştırılır ve açık bir isteği ikinci kez açmaz.
#
# Gereksinimler: curl, jq
# Kullanım: ./scripts/provision.sh   (üretim: ADMIN_KEY=<kişisel anahtar> ./scripts/provision.sh)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

# shellcheck source=scripts/lib.sh
. "${SCRIPT_DIR}/lib.sh"
load_env

HTTP="http://localhost:${HOST_HTTP_PORT:-6650}"
# Üretim profilinde kişisel yönetici anahtarı: ADMIN_KEY=… ./scripts/provision.sh
KEY="${ADMIN_KEY:-${API_KEY:?API_KEY .env içinde yok — ./scripts/setup.sh}}"
IP="${HOST_LAN_IP:?HOST_LAN_IP .env içinde yok — ./scripts/setup.sh}"
MTLS_ID="sample-mtls"
MTLS_CONTAINER_PORT=8092

# Anahtar komut satırına yazılmaz (lib.sh → curl_with_key).
api() { curl_with_key "${KEY}" -fsS "$@"; }

for _ in $(seq 1 60); do
    curl -fsS "${HTTP}/health" >/dev/null 2>&1 && break
    sleep 1
done
curl -fsS "${HTTP}/health" >/dev/null 2>&1 || { echo "Host yanıt vermiyor: ${HTTP}" >&2; exit 1; }

# Üretim profilinde (iki kişi onayı) yazmalar onay bekler; istek kişisel bir
# anahtarla yapılmalı (paylaşılan API_KEY ile kapı istekleri reddeder).
if is_production && [ -z "${ADMIN_KEY:-}" ]; then
    echo "!! Üretim profili: provision.sh kişisel yönetici anahtarıyla çalışır: ADMIN_KEY=… ./scripts/provision.sh" >&2
    exit 2
fi

# Onay bekleyen (ya da onaylanıp çalıştırılmayı bekleyen) istekler. Yeniden
# çalıştırınca aynı istek ikinci kez açılmaz.
PENDING=()
OPEN_REQUESTS="$(api "${HTTP}/api/v1/change-requests?status=open" 2>/dev/null || echo '[]')"
# $1 = yol, $2 = Config API (boş = hangisi olursa), $3 = özette geçmesi gereken adlar (JSON dizi, isteğe bağlı)
open_request() {
    echo "${OPEN_REQUESTS}" | jq -r --arg p "$1" --arg s "$2" --argjson names "${3:-[]}" \
        'first(.[] | select(.path == $p and ($s == "" or .configApiId == $s) and (.summary as $sum | all($names[]; . as $n | $sum | contains($n)))) | .id) // empty' 2>/dev/null || true
}
# Kapılı bir yazma: 202 = onaya düştü (numarası PENDING'e), 2xx = yapıldı, başka = durur.
# $1 = ne yapıldığı (mesaj için), geri kalanı curl seçenekleri.
gated_write() {
    local what="$1"; shift
    local out status cr
    out="$(mktemp)"
    status="$(curl_with_key "${KEY}" -sS -o "${out}" -w '%{http_code}' "$@")" || status=000
    case "${status}" in
        202)
            cr="$(jq -r '.changeRequestId // "?"' "${out}" 2>/dev/null || echo '?')"
            PENDING+=("#${cr}")
            echo ">> ${what}: onaya düştü (#${cr}); başka bir yönetici Dashboard → Onaylar'dan onaylayınca sunucu kendisi uygular"
            ;;
        2[0-9][0-9]) echo ">> ${what}: yapıldı" ;;
        *)
            echo "!! ${what}: olmadı (HTTP ${status}): $(jq -r '.error // .message // empty' "${out}" 2>/dev/null || cat "${out}")" >&2
            rm -f "${out}"
            exit 1
            ;;
    esac
    rm -f "${out}"
}

# ── 1. mTLS Config API ──────────────────────────────────────────────────────
# İstemci sertifikalarını imzalayan CA'yı sunucu her açılışta truststore'a koyar;
# mTLS dinleyicisi için başka bir şey gerekmez.
MTLS_READY=0
if api "${HTTP}/api/v1/all-configs" | jq -e --arg id "${MTLS_ID}" 'any(.[]; .id == $id and .running)' >/dev/null; then
    echo ">> mTLS Config API zaten çalışıyor (${MTLS_ID})"
    MTLS_READY=1
elif cr="$(open_request /api/v1/config-apis/start "${MTLS_ID}")" && [ -n "${cr}" ]; then
    PENDING+=("#${cr}")
    echo ">> mTLS Config API başlatma isteği zaten onay bekliyor (#${cr}): Dashboard → Onaylar"
else
    gated_write "mTLS Config API başlatma (${MTLS_ID}, dışarıda :${HOST_MTLS_PORT:-6652})" \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"id\":\"${MTLS_ID}\",\"port\":${MTLS_CONTAINER_PORT},\"mode\":\"mtls\"}" \
        "${HTTP}/api/v1/config-apis/start"
    [ "${#PENDING[@]}" -eq 0 ] && MTLS_READY=1
fi

# ── 2. Host'un kendi adresleri için pin kaydı ──────────────────────────────
# LAN IP'si ve telefonlar bir adla bağlanıyorsa o ad (PUBLIC_HOST). İkisi tek
# istekte yazılır: iki kişi onayında ayrı istekler birbirinin kaydını geri alırdı.
PINS="$(host_pins)" || true
[ -n "${PINS}" ] || { echo "Sunucu pin'leri okunamadı (data/certs/demo-server.pins) — host ayakta mı?" >&2; exit 1; }
PRIMARY="$(printf '%s\n' "${PINS}" | sed -n 1p)"
BACKUP="$(printf '%s\n' "${PINS}" | sed -n 2p)"
OWN_HOSTS="$(jq -cn --arg ip "${IP}" --arg name "${PUBLIC_HOST:-}" '[$ip] + (if $name == "" then [] else [$name] end)')"
cfg="$(curl -fsS "${HTTP}/api/v1/certificate-config?signed=false")"
# Doğru pin'lerle kayıtlı olmayanlar.
missing="$(echo "${cfg}" | jq -c --argjson hs "${OWN_HOSTS}" --arg p "${PRIMARY}" --arg b "${BACKUP}" \
    '. as $c | [$hs[] | select(. as $h | ($c.pins | any(.hostname == $h and .sha256 == [$p, $b])) | not)]')"
names="$(echo "${missing}" | jq -r 'join(", ")')"

if [ "${missing}" = "[]" ]; then
    echo ">> $(echo "${OWN_HOSTS}" | jq -r 'join(", ")') zaten doğru pin'lerle kayıtlı"
elif cr="$(open_request /api/v1/certificate-config "" "${missing}")" && [ -n "${cr}" ]; then
    PENDING+=("#${cr}")
    echo ">> ${names} için pin kaydı zaten onay bekliyor (#${cr}): Dashboard → Onaylar"
else
    # Önce canlı kontrolün deneme çalıştırması: sunucu bu pin'leri yayımlamadan
    # önce host'un şu an sunduğu sertifikayla karşılaştırır; tutmazsa burada söylenir.
    entries="$(jq -cn --argjson hs "${missing}" --arg p "${PRIMARY}" --arg b "${BACKUP}" '[$hs[] | {hostname: ., sha256: [$p, $b]}]')"
    live="$(api -X POST -H 'Content-Type: application/json' -d "{\"pins\":${entries}}" "${HTTP}/api/v1/pins/live-check" 2>/dev/null || echo '{}')"
    if echo "${live}" | jq -e '.passed == false' >/dev/null 2>&1; then
        reason="$(echo "${live}" | jq -r '[.checks[] | select(.matched | not) | "\(.hostname): \(.error // "sunulan sertifika yeni pin setinde yok")"] | join("; ")')"
        # Kip sunucunun o anki ayarı (panelden de değişebilir), .env değil.
        if [ "$(echo "${live}" | jq -r .mode)" = "enforce" ]; then
            echo "!! ${names} için canlı sertifika kontrolü geçmedi: ${reason}" >&2
            echo "!! PIN_LIVE_CHECK=enforce: sunucu bu pin kaydını reddeder. .env'de LIVE_CHECK_HOST_MAP'i ve sunucu sürümünü kontrol et." >&2
            exit 1
        fi
        echo "!! Uyarı: ${names} için canlı sertifika kontrolü geçmedi: ${reason}" >&2
    fi

    body="$(echo "${cfg}" | jq --argjson hs "${missing}" --argjson es "${entries}" '
        {version: 0, forceUpdate: false,
         pins: ([.pins[] | select(.hostname as $h | $hs | index($h) | not)] + $es)}')"
    gated_write "${names} için pin kaydı" -X PUT -H 'Content-Type: application/json' -d "${body}" "${HTTP}/api/v1/certificate-config"
fi

# ── 3. Mock hedef host'lar (TLS ve mTLS) ───────────────────────────────────
# Sunucu her biri için kendi imzaladığı bir sertifika üretir ve pin kaydını
# varsayılan Config API'ye ekler; mock dinleyici o sertifikayla açılır.
# Uygulama bu adları host IP'sine çözümler (MockDns) ve pinli bağlanır.
ensure_mock() {
    local host="$1" port="$2" mtls="$3"
    local status
    status="$(api "${HTTP}/api/v1/hosts/${host}/status" 2>/dev/null || echo '{}')"
    if ! echo "${status}" | jq -e '.hasCertificate == true' >/dev/null 2>&1; then
        api -X POST -H 'Content-Type: application/json' -d "{\"hostname\":\"${host}\"}" \
            "${HTTP}/api/v1/management/hosts/default-tls/generate-cert" >/dev/null
        echo ">> ${host} için sertifika üretildi ve pin kaydı eklendi"
    fi
    local mode="tls"
    [ "${mtls}" = "true" ] && mode="mtls"
    # Çalışıyor ama yanlış kipte (eski bir sunucu yeniden açılışta mTLS mock'unu TLS
    # olarak başlatıyordu): aynı portta istenen kiple yeniden başlatılır.
    if echo "${status}" | jq -e --arg m "${mode}" '.mockServerRunning == true and .mockServerMode == $m' >/dev/null 2>&1; then
        echo ">> ${host} mock host'u zaten çalışıyor"
    else
        api -X POST -H 'Content-Type: application/json' -d "{\"port\":${port},\"mtls\":${mtls}}" \
            "${HTTP}/api/v1/hosts/${host}/start-mock" >/dev/null
        echo ">> ${host} mock host'u başlatıldı (container :${port}, mtls=${mtls})"
    fi
}
if is_production; then
    # Mock host'lar yalnızca deneme içindir; üretim profilinde portları da yayımlanmaz.
    echo ">> Üretim profili: mock hedef host'lar kurulmadı (yalnızca deneme içindir)"
else
    ensure_mock "mock-tls.sample" 8443 false
    ensure_mock "mock-mtls.sample" 8444 true
fi

echo ""
if [ "${#PENDING[@]}" -gt 0 ]; then
    echo "== Onay bekleyenler: ${PENDING[*]} =="
    echo "  Başka bir yönetici Dashboard → Onaylar'dan onaylasın, sonra ./scripts/provision.sh'ı yeniden çalıştır."
else
    echo "== Hazır =="
fi
[ "${MTLS_READY}" = 1 ] && echo "  mTLS Config API : https://${PUBLIC_HOST:-${IP}}:${HOST_MTLS_PORT:-6652}/ (istemci sertifikası zorunlu)"
if ! is_production; then
    echo "  Mock TLS host   : https://mock-tls.sample:${HOST_MOCK_TLS_PORT:-6653}/health  (ad → ${IP})"
    echo "  Mock mTLS host  : https://mock-mtls.sample:${HOST_MOCK_MTLS_PORT:-6654}/health (ad → ${IP})"
fi
echo "  Pin'li host'lar : $(curl -fsS "${HTTP}/api/v1/certificate-config?signed=false" | jq -r '[.pins[].hostname] | join(", ")')"
