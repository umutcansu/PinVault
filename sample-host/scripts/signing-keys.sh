#!/usr/bin/env bash
# İmzalama anahtarlarının çevrimdışı araçları: yedek ve kurtarma anahtarı
# üretme, imzalama anahtarı setini (anahtar döndürme/iptal) kurtarma
# anahtarıyla imzalayıp sunucuya yükleme, bir anahtarı sunucunun yerel
# imzalayıcısına kurma.
#
# ÜRETİMDE: özel anahtarlar bu betikle ÜRETİLMEZ ve sunucuda durmaz. Onları
# internete kapalı bir makinede scripts/offline-keygen.sh üretir (parolayla
# şifreli). Anahtar seti imzalama (keyset) ve public key okuma (pub) o çevrimdışı
# makinede çalıştırılır; sunucuda yalnızca `upload` ve `server-keys` kullanılır.
# Üretim profilindeki bir kurulumda `gen` çalışmaz.
#
# Buradaki `gen` şifresiz anahtar üretir: yalnızca demo ve uçtan uca testler için.
#
#   ./scripts/signing-keys.sh gen recovery-1          # offline-keys/recovery-1.{pem,pub}
#   ./scripts/signing-keys.sh gen backup-1            # APK'ya gömülecek yedek imza anahtarı
#   ./scripts/signing-keys.sh gen next-1 --curve P-384  # eğri: P-256 (varsayılan) ya da P-384
#   ./scripts/signing-keys.sh pub recovery-1          # Base64 X.509 public key
#   ./scripts/signing-keys.sh server-keys             # sunucunun şu an imzaladığı anahtarlar
#   ./scripts/signing-keys.sh normalize <anahtar>     # başka biçimde yazılmış anahtarın standart biçimi
#   ./scripts/signing-keys.sh keyset -v 2 -k server,backup-1 -s recovery-1 -a default-tls,sample-mtls -o keyset-v2.json
#       -a: setin geçerli olduğu Config API kimlikleri (uygulamadaki serverScope). Sunucunun
#       HER Config API'si yazılır; yazılırsa başka bir kurulumun seti bu cihazlarca kabul
#       edilmez. Kurtarma anahtarını kurulumlar arasında ASLA paylaşmayın.
#   ./scripts/signing-keys.sh sign keyset-v2.json -s recovery-2   # var olan set dosyasına imza ekle (içeriği gösterir, onay sorar; -y sormaz)
#       Kurtarma anahtarları ayrı kişilerdeyse (ör. uygulamanın eski ve yeni sürümlerinin
#       anahtarları) set elden ele imzalanır; içeriği değişmez, yalnızca imza eklenir.
#   ./scripts/signing-keys.sh upload keyset-v2.json   # PUT /api/v1/signing-keyset
#   ./scripts/signing-keys.sh install backup-1        # data/signing-key.pem olarak kur (yeniden başlatma gerekir)
#   ./scripts/signing-keys.sh install backup-1 next   # data/signing-key-next.pem (CONFIG_SIGNERS=local,local:next)
#   (install yerindeki anahtarın kopyasını data/signing-key*.pem.<tarih>.bak olarak
#   saklar; üretim profilinde yalnızca --emergency ile çalışır)
#
# -k listesinde: offline-keys/ altındaki bir ad, bir .pub dosyası, doğrudan
# Base64 anahtar ya da "server" (sunucunun etkin imzalayıcıları).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

# shellcheck source=scripts/lib.sh
. "${SCRIPT_DIR}/lib.sh"
load_env
HTTP="http://localhost:${HOST_HTTP_PORT:-6650}"
KEYS_DIR="${OFFLINE_KEYS_DIR:-${ROOT_DIR}/offline-keys}"

die() { echo "$*" >&2; exit 1; }

key_file() { # ad ya da yol → PKCS#8 PEM dosyası
    local ref="$1"
    if [ -f "${ref}" ]; then echo "${ref}"; return; fi
    [ -f "${KEYS_DIR}/${ref}.pem" ] || die "Anahtar yok: ${KEYS_DIR}/${ref}.pem (önce: $0 gen ${ref})"
    echo "${KEYS_DIR}/${ref}.pem"
}

pub_of() { # ad | .pub | .pem | Base64 → Base64 X.509 SubjectPublicKeyInfo
    local ref="$1"
    if [ -s "${KEYS_DIR}/${ref}.pub" ]; then tr -d ' \n' < "${KEYS_DIR}/${ref}.pub"; return; fi
    case "${ref}" in
        *.pub) tr -d ' \n' < "${ref}"; return ;;
        *.pem)
            # Yanındaki .pub varsa onu kullan: parolayla şifreli anahtar boşuna açılmasın.
            if [ -s "${ref%.pem}.pub" ]; then tr -d ' \n' < "${ref%.pem}.pub"; return; fi
            openssl pkey -in "${ref}" -pubout -outform DER | openssl base64 -A; return ;;
    esac
    [ -f "${KEYS_DIR}/${ref}.pem" ] && { openssl pkey -in "${KEYS_DIR}/${ref}.pem" -pubout -outform DER | openssl base64 -A; return; }
    # Doğrudan Base64 anahtar: gerçekten bir EC anahtarı mı?
    printf '%s' "${ref}" | openssl base64 -d -A 2>/dev/null | openssl pkey -pubin -inform DER -noout 2>/dev/null \
        || die "Tanınmayan anahtar: ${ref}"
    printf '%s' "${ref}"
}

# Bir JSON metninde aynı nesnede iki kez geçen alanlar: jq ayrıştırırken yinelenenin
# yalnız sonuncusunu tutar, --stream ise her üyenin olaylarını ayrı ayrı verir. Ham
# metnin olay sayısı jq'nun tek kopyaya indirdiği metninkinden fazlaysa bir alan
# yinelenmiştir (her üye en az bir olay üretir). Çıktı: yinelenen alanların yolları
# (boşsa yineleme yok); JSON değilse çıkış kodu 1.
duplicate_keys() {
    local raw canon
    raw="$(printf '%s' "$1" | jq -c --stream . 2>/dev/null)" || return 1
    canon="$(printf '%s' "$1" | jq -c . 2>/dev/null | jq -c --stream . 2>/dev/null)" || return 1
    [ "$(printf '%s\n' "${raw}" | wc -l)" -eq "$(printf '%s\n' "${canon}" | wc -l)" ] && return 0
    # Hangi alan: bir yaprağın yolu (dizi sıraları dahil) tek bir üyeden yalnız bir kez gelir;
    # iki kez gelen yol yinelenen bir alandır. (Yalnız boş kap olarak yinelenen bir alan "?" çıkar.)
    printf '%s\n' "${raw}" | jq -rs '
        [ .[] | select(length == 2) | .[0] | map(tostring) | join(".") ]
        | group_by(.) | map(select(length > 1) | .[0]) | join(", ")' 2>/dev/null | grep . || echo "?"
}

curve_openssl() { # P-256 | P-384 → openssl'in eğri adı
    case "$1" in
        P-256|p-256) echo prime256v1 ;;
        P-384|p-384) echo secp384r1 ;;
        *) die "Bilinmeyen eğri: $1 (P-256 ya da P-384)" ;;
    esac
}

curve_of() { # Base64 SPKI → P-256 | P-384 | P-521 | ?
    local oid
    oid="$(printf '%s' "$1" | openssl base64 -d -A 2>/dev/null | openssl pkey -pubin -inform DER -noout -text 2>/dev/null | sed -n 's/^ASN1 OID: *//p')"
    case "${oid}" in
        prime256v1) echo P-256 ;;
        secp384r1) echo P-384 ;;
        secp521r1) echo P-521 ;;
        *) echo "?" ;;
    esac
}

key_id() { # Base64 SPKI → Base64 SHA-256 (cihazın ve sunucunun gösterdiği anahtar kimliği)
    printf '%s' "$1" | openssl base64 -d -A | openssl dgst -sha256 -binary | openssl base64 -A
}

server_keys() {
    curl -fsS "${HTTP}/api/v1/signing-key" | jq -r '.signers[].publicKey'
}

admin_key() {
    [ -n "${ADMIN_KEY:-}" ] && { echo "${ADMIN_KEY}"; return; }
    [ -n "${API_KEY:-}" ] && { echo "${API_KEY}"; return; }
    die "Yönetici anahtarı yok: ADMIN_KEY=... ile ver ya da .env'de API_KEY olsun."
}

cmd="${1:-}"; shift || true
case "${cmd}" in
    gen)
        name="${1:?Kullanım: $0 gen <ad> [--curve P-256|P-384]}"; shift
        curve="P-256"
        while [ $# -gt 0 ]; do
            case "$1" in
                --curve) curve="${2:?--curve P-256|P-384}"; shift 2 ;;
                *) die "Bilinmeyen seçenek: $1" ;;
            esac
        done
        ossl_curve="$(curve_openssl "${curve}")"
        if is_production; then
            die "Üretim profili: çevrimdışı anahtarlar sunucuda üretilmez. Başka bir makinede: ./scripts/offline-keygen.sh keys ${name}"
        fi
        mkdir -p "${KEYS_DIR}"; chmod 700 "${KEYS_DIR}"
        [ -e "${KEYS_DIR}/${name}.pem" ] && die "Zaten var: ${KEYS_DIR}/${name}.pem (üzerine yazılmaz)"
        umask 077
        tmp="$(mktemp)"
        # Adlandırılmış eğri, sıkıştırılmamış nokta: sunucunun ve kütüphanelerin okuduğu tek biçim.
        openssl ecparam -name "${ossl_curve}" -genkey -noout -out "${tmp}" 2>/dev/null
        openssl pkcs8 -topk8 -nocrypt -in "${tmp}" -out "${KEYS_DIR}/${name}.pem"
        rm -f "${tmp}"
        { pub_of "${KEYS_DIR}/${name}.pem"; echo; } > "${KEYS_DIR}/${name}.pub"
        echo "Üretildi: ${KEYS_DIR}/${name}.pem (özel, 0600) ve ${name}.pub"
        echo "public key : $(cat "${KEYS_DIR}/${name}.pub")"
        echo "key id     : $(key_id "$(cat "${KEYS_DIR}/${name}.pub")")"
        echo "eğri       : $(curve_of "$(cat "${KEYS_DIR}/${name}.pub")")"
        ;;
    pub)
        pub_of "${1:?Kullanım: $0 pub <ad|dosya>}"; echo
        ;;
    normalize)
        # Sıkıştırılmış nokta ya da açık parametrelerle yazılmış bir P-256/P-384/P-521
        # anahtarını cihazların okuduğu tek biçime çevirir (adlı eğri, sıkıştırılmamış
        # nokta): aynı anahtar, başka yazılış. Başka eğri ya da tür için biçim yoktur.
        ref="${1:?Kullanım: $0 normalize <Base64 | .pub | PEM dosyası>}"
        if [ -f "${ref}" ]; then text="$(cat "${ref}")"; else text="${ref}"; fi
        body="$(printf '%s\n' "${text}" | grep -v -e '^-----' | tr -d ' \t\r\n')"
        out="$(printf '%s' "${body}" | openssl base64 -d -A 2>/dev/null \
            | openssl ec -pubin -inform DER -conv_form uncompressed -param_enc named_curve -pubout -outform DER 2>/dev/null \
            | openssl base64 -A)" || true
        [ -n "${out}" ] || die "Okunamadı: EC public key değil, bu eğri desteklenmiyor (cihazlar P-256, P-384, P-521 okur; yeni anahtar gerekir) ya da açık parametreli bir anahtar ve bu openssl onu çeviremiyor (OpenSSL 3 gerekir; LibreSSL çeviremez)."
        size="$(printf '%s' "${out}" | openssl base64 -d -A | wc -c | tr -d ' ')"
        case "$(curve_of "${out}"):${size}" in
            P-256:91|P-384:120|P-521:158) ;;
            *) die "Standart biçime çevrilemedi (eğri: $(curve_of "${out}")). Açık parametreli bir anahtar için OpenSSL 3 gerekir (LibreSSL çeviremez); sunucunun hata mesajı da standart biçimi yazar." ;;
        esac
        [ "${out}" = "${body}" ] && echo "Zaten standart biçimde." >&2
        echo "${out}"
        ;;
    server-keys)
        server_keys
        ;;
    keyset)
        version="" keys="" signers="" required="" out="" apis=""
        while [ $# -gt 0 ]; do
            case "$1" in
                -v) version="$2"; shift 2 ;;
                -k) keys="$2"; shift 2 ;;
                -s) signers="$2"; shift 2 ;;
                -r) required="$2"; shift 2 ;;
                -a) apis="$2"; shift 2 ;;
                -o) out="$2"; shift 2 ;;
                *) die "Bilinmeyen seçenek: $1" ;;
            esac
        done
        [ -n "${version}" ] && [ -n "${keys}" ] && [ -n "${signers}" ] \
            || die "Kullanım: $0 keyset -v <sürüm> -k <anahtar,...> -s <kurtarma-anahtarı,...> [-r <eşik>] [-a <configApiId,...>] [-o dosya]"
        list=()
        IFS=',' read -r -a refs <<<"${keys}"
        for ref in "${refs[@]}"; do
            if [ "${ref}" = "server" ]; then
                while IFS= read -r k; do [ -n "${k}" ] && list+=("${k}"); done < <(server_keys)
            else
                list+=("$(pub_of "${ref}")")
            fi
        done
        # Tekrarsız, sıralı: aynı set her seferinde aynı baytlarla imzalansın.
        # (mapfile yok: macOS'un bash 3.2'siyle de çalışsın.)
        sorted="$(printf '%s\n' "${list[@]}" | sort -u)"
        count="$(printf '%s\n' "${sorted}" | grep -c .)"
        keys_json="$(printf '%s\n' "${sorted}" | sed 's/.*/"&"/' | paste -sd, -)"; keys_json="[${keys_json}]"
        # -a: setin yapıldığı Config API'ler (payload'ın içinde, yani kurtarma imzasının altında).
        apis_json=""
        if [ -n "${apis}" ]; then
            IFS=',' read -r -a api_ids <<<"${apis}"
            for id in "${api_ids[@]}"; do
                printf '%s' "${id}" | grep -Eq '^[A-Za-z0-9._:-]{1,64}$' || die "Geçersiz Config API kimliği: ${id}"
            done
            apis_json="$(printf '%s\n' "${api_ids[@]}" | sort -u | sed 's/.*/"&"/' | paste -sd, -)"; apis_json=",\"configApiIds\":[${apis_json}]"
        else
            echo "UYARI: -a verilmedi: set hiçbir Config API'ye bağlı değil. Aynı kurtarma anahtarını taşıyan başka bir kurulum bu seti cihazlarınıza sunabilir." >&2
        fi
        payload="{\"type\":\"pinvault-signing-keys\",\"version\":${version},\"keys\":${keys_json}${required:+,\"requiredSignatures\":${required}}${apis_json}}"
        sigs=""
        IFS=',' read -r -a signer_refs <<<"${signers}"
        for s in "${signer_refs[@]}"; do
            file="$(key_file "${s}")"
            sig="$(printf '%s' "${payload}" | openssl dgst -sha256 -sign "${file}" | openssl base64 -A)"
            kid="$(key_id "$(pub_of "${file}")")"
            sigs="${sigs}{\"keyId\":\"${kid}\",\"signature\":\"${sig}\"},"
        done
        wire="{\"payload\":\"${payload//\"/\\\"}\",\"signatures\":[${sigs%,}]}"
        if [ -n "${out}" ]; then
            printf '%s\n' "${wire}" > "${out}"
            echo "Anahtar seti v${version}: ${count} anahtar, ${#signer_refs[@]} kurtarma imzası → ${out}" >&2
        else
            printf '%s\n' "${wire}"
        fi
        ;;
    sign)
        file="${1:?Kullanım: $0 sign <keyset.json> -s <kurtarma-anahtarı,...> [-o dosya] [-y]}"; shift
        signers="" out="" yes=""
        while [ $# -gt 0 ]; do
            case "$1" in
                -s) signers="$2"; shift 2 ;;
                -o) out="$2"; shift 2 ;;
                -y) yes=1; shift ;;
                *) die "Bilinmeyen seçenek: $1" ;;
            esac
        done
        [ -f "${file}" ] || die "Dosya yok: ${file}"
        [ -n "${signers}" ] || die "Kullanım: $0 sign <keyset.json> -s <kurtarma-anahtarı,...> [-o dosya] [-y]"
        # İmzalanan şey dosyadaki payload metninin kendisidir: yeniden kurulmaz, bir baytı değişmez.
        payload="$(jq -er '.payload | select(type == "string")' "${file}")" || die "${file} bir anahtar seti dosyası değil (payload yok)."
        # Aynı alanı iki kez taşıyan bir payload'u iPhone'lar ilk değeriyle, Android ve
        # sunucu son değeriyle okur: imzacı bir şey görür, telefonların bir kısmı başka
        # bir şey uygular (inceleme 2026-12-12, F1). Böyle bir set imzalanmaz.
        dup="$(duplicate_keys "${payload}")" || die "Payload okunamadı: JSON değil."
        [ -z "${dup}" ] || die "Payload'da aynı alan birden fazla geçiyor (${dup}). Bu set imzalanmaz; seti 'keyset' ile yeniden kurun."
        # Kurtarma imzası telefonlara "bu anahtarlara güvenin" demektir: imzacı neyi
        # imzaladığını görür. Set elden ele dolaşırken bir öncekinin değiştirmediği
        # buradan anlaşılır.
        {
            echo "İmzalanacak set (${file}):"
            printf '%s' "${payload}" | jq -r '"  sürüm             : \(.version)",
                "  gereken imza      : \(.requiredSignatures // 1)",
                "  Config API        : \((.configApiIds // [.configApiId // empty]) | if length == 0 then "(adlandırılmamış!)" else join(", ") end)",
                "  anahtarlar (\(.keys | length)):"' 2>/dev/null || die "Payload okunamadı: JSON değil."
            while IFS= read -r k; do
                [ -n "${k}" ] || { echo "    (boş giriş!)"; continue; }
                echo "    $(key_id "${k}" 2>/dev/null || echo '?')  $(curve_of "${k}")"
            done < <(printf '%s' "${payload}" | jq -r '.keys[]')
            echo "  mevcut imzalar    : $(jq '.signatures | length' "${file}")"
        } >&2
        if [ -z "${yes}" ] && [ -t 0 ]; then
            printf 'Bu seti imzalıyor musunuz? [e/H] ' >&2
            read -r answer
            case "${answer}" in e|E|evet|Evet|y|Y|yes) ;; *) die "İmzalanmadı." ;; esac
        fi
        wire="$(cat "${file}")"
        added=0
        IFS=',' read -r -a signer_refs <<<"${signers}"
        for s in "${signer_refs[@]}"; do
            key="$(key_file "${s}")"
            kid="$(key_id "$(pub_of "${key}")")"
            if printf '%s' "${wire}" | jq -e --arg kid "${kid}" '.signatures | any(.keyId == $kid)' >/dev/null; then
                echo "Zaten imzalamış, atlandı: ${s} (${kid})" >&2
                continue
            fi
            sig="$(printf '%s' "${payload}" | openssl dgst -sha256 -sign "${key}" | openssl base64 -A)"
            wire="$(printf '%s' "${wire}" | jq -c --arg kid "${kid}" --arg sig "${sig}" '.signatures += [{keyId: $kid, signature: $sig}]')"
            added=$((added + 1))
        done
        total="$(printf '%s' "${wire}" | jq '.signatures | length')"
        # Cihazlar ve sunucu yalnızca ilk 16 imza girdisine bakar.
        [ "${total}" -le 16 ] || die "Sette ${total} imza olurdu; cihazlar ilk 16'sına bakar."
        printf '%s\n' "${wire}" > "${out:-${file}}"
        echo "${added} imza eklendi; sette ${total} kurtarma imzası var → ${out:-${file}}" >&2
        ;;
    upload)
        file="${1:?Kullanım: $0 upload <keyset.json>}"
        # Anahtar komut satırına yazılmaz (lib.sh → curl_with_key).
        curl_with_key "$(admin_key)" -sS -X PUT "${HTTP}/api/v1/signing-keyset" \
            -H 'Content-Type: application/json' \
            --data-binary @"${file}" -w '\nHTTP %{http_code}\n'
        ;;
    install)
        emergency=0
        if [ "${1:-}" = "--emergency" ]; then emergency=1; shift; fi
        name="${1:?Kullanım: $0 install [--emergency] <ad> [imzalayıcı-adı]}"
        signer="${2:-}"
        # Bu adım özel anahtarı sunucunun diskine koyar (yerel imzalayıcı olarak).
        # Üretimde yalnızca acil durumda (bir imzalayıcı kayboldu), bilerek
        # (--emergency) ve anahtar dosyası bu dizinin DIŞINDAKİ bir yoldan (ör. takılı
        # şifreli disk) verilerek yapılır; parolayı openssl sorar.
        if is_production && [ "${emergency}" = 0 ]; then
            die "Üretim profili: install çevrimdışı bir özel anahtarı sunucunun diskine koyar; o andan sonra o anahtar çevrimdışı değildir.
Yalnızca bir imzalayıcı kaybolduysa ve bilerek: $0 install --emergency /takili-disk/backup-1.pem
(README → \"İşletim\" → \"Bir imzalayıcı kaybolursa\"). Sonra yeni bir yedek üretip anahtar setiyle duyur."
        fi
        file="$(key_file "${name}")"
        target="data/signing-key${signer:+-${signer}}.pem"
        umask 077
        # Yerindeki anahtarın üzerine yazmadan önce bir kopyası (geri dönmek için).
        # data/ altında kalır (git'e girmez); işin bitince sil.
        if [ -f "${target}" ]; then
            previous="${target}.$(date +%Y%m%d-%H%M%S).bak"
            cp -p "${target}" "${previous}"
            echo "Önceki anahtar saklandı: ${previous} (gerekmiyorsa sil)"
        fi
        {
            openssl pkcs8 -topk8 -nocrypt -in "${file}" -outform DER | openssl base64 -A; echo
            pub_of "${file}"
        } > "${target}.tmp"
        mv "${target}.tmp" "${target}"
        echo "Kuruldu: ${target} (SIGNING_KEY_PASSWORD açıksa sunucu ilk açılışta şifreler)."
        if [ -n "${signer}" ]; then
            echo "Etkinleştir: ./scripts/env-override.sh set CONFIG_SIGNERS=local,local:${signer}"
        else
            echo "Etkinleştir: docker compose restart pinvault-host"
        fi
        ;;
    *)
        sed -n '2,27p' "$0"; exit 2 ;;
esac
