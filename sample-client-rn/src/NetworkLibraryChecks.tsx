// Test kontrolü (yalnız debug): React Native'in kendi ağ yolları PinVault'tan
// geçiyor mu? fetch, axios (XMLHttpRequest üstünden), <Image> (Image.prefetch)
// ve WebSocket önce pinli hedefe, sonra pin listesinde olmayan sunucuya bağlanır.
// Pinli hedef bağlanmalı, öteki reddedilmeli. Eklenti README'sindeki
// "Which networking libraries are pinned" tablosunun ilk satırları bunlar.
import React from 'react';
import { Image } from 'react-native';
import axios from 'axios';
import { TARGET_URL, UNPINNED_URL } from './pinvault';
import { describeError, useAction } from './state';
import { Button, Card, Status } from './ui';

// tls: hata metni TLS / pin reddini adıyla söylüyor (sunucuya ulaşıldı ve reddedildi).
type Outcome = { connected: boolean; detail: string; tls?: boolean };

// Bağlantı kurulamadı mı, yoksa kuruldu da cevap işe yaramadı mı? (<Image> hedefin
// HTML'ini çözemez, WebSocket düz HTTP cevabını kabul etmez: ikisi de bağlantı demek.)
const TLS_REFUSAL = /ssl|tls|certificate|pin|trust|handshake|secure connection|cancel|-999|-120[0-9]/i;

const short = (s: string) => s.replace(/\s+/g, ' ').slice(0, 160);

// fetch ve axios hatayı çoğu zaman genel bir metinle verir ("Network request failed"):
// ret mi, ulaşılamama mı, bu satırdan anlaşılmaz (aşağıda: reachedAndRefused).
const failed = (e: unknown): Outcome => {
  const detail = describeError(e);
  return { connected: false, detail, tls: TLS_REFUSAL.test(detail) };
};

async function viaFetch(url: string): Promise<Outcome> {
  try {
    const r = await fetch(url);
    return { connected: true, detail: `HTTP ${r.status}` };
  } catch (e) {
    return failed(e);
  }
}

async function viaAxios(url: string): Promise<Outcome> {
  try {
    const r = await axios.get<string>(url, { timeout: 20000, responseType: 'text', validateStatus: () => true });
    return { connected: true, detail: `HTTP ${r.status}` };
  } catch (e) {
    return failed(e);
  }
}

async function viaImage(url: string): Promise<Outcome> {
  try {
    await Image.prefetch(`${url}?t=${Date.now()}`);
    return { connected: true, detail: 'indirildi' };
  } catch (e) {
    const detail = describeError(e);
    const tls = TLS_REFUSAL.test(detail);
    return { connected: !tls, detail, tls };
  }
}

function viaWebSocket(url: string): Promise<Outcome> {
  const wss = url.replace(/^https:/, 'wss:');
  return new Promise((resolve) => {
    const ws = new WebSocket(wss);
    let done = false;
    const finish = (o: Outcome) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(o);
    };
    const timer = setTimeout(() => {
      ws.close();
      finish({ connected: false, detail: '15 saniyede cevap yok' });
    }, 15000);
    ws.onopen = () => {
      ws.close();
      finish({ connected: true, detail: 'açıldı' });
    };
    // React Native hatanın metnini "close" olayının reason'ında, bazen "error"un message'ında verir.
    ws.onerror = (e) => {
      const detail = String((e as unknown as { message?: string }).message ?? '');
      const tls = TLS_REFUSAL.test(detail);
      if (detail) finish({ connected: !tls, detail, tls });
    };
    ws.onclose = (e) => {
      const detail = `kod ${e.code}: ${e.reason || 'sebep yok'}`;
      const tls = TLS_REFUSAL.test(e.reason ?? '');
      finish({ connected: !tls, detail, tls });
    };
  });
}

const CHECKS: [string, (url: string) => Promise<Outcome>][] = [
  ['fetch', viaFetch],
  ['axios', viaAxios],
  ['<Image>', viaImage],
  ['WebSocket', viaWebSocket],
];

export function NetworkLibraryChecks() {
  const action = useAction('');

  const run = () =>
    action.run('⏳ Ağ kütüphaneleri deneniyor…', async () => {
      const results: { name: string; pinned: Outcome; other: Outcome }[] = [];
      for (const [name, check] of CHECKS) {
        results.push({ name, pinned: await check(TARGET_URL), other: await check(UNPINNED_URL) });
      }
      // Pinsiz sunucuya ulaşılabildiğinin kanıtı: yollardan en az biri TLS reddini adıyla
      // söyledi. Yoksa "bağlanamadı" ağ hatası da olabilir ve hiçbir satır geçmiş sayılmaz.
      const reachedAndRefused = results.some((r) => r.other.tls);
      const lines: string[] = [];
      let passed = 0;
      for (const { name, pinned, other } of results) {
        const refused = !other.connected && (other.tls || reachedAndRefused);
        const ok = pinned.connected && refused;
        if (ok) passed++;
        const otherText = other.connected
          ? 'BAĞLANDI'
          : refused
            ? 'reddedildi'
            : 'BAĞLANAMADI (ret mi, ağ hatası mı belli değil)';
        lines.push(
          `${ok ? '✅' : '❌'} ${name}\n` +
            `   pinli: ${pinned.connected ? 'bağlandı' : 'BAĞLANAMADI'} (${short(pinned.detail)})\n` +
            `   pinsiz: ${otherText} (${short(other.detail)})`,
        );
      }
      return `Ağ kütüphaneleri: ${passed}/${CHECKS.length} geçti\n${TARGET_URL} · ${UNPINNED_URL}\n${lines.join('\n')}`;
    });

  return (
    <Card title="Ağ kütüphaneleri (yalnız debug)">
      <Button testID="networkChecksButton" label="fetch / axios / <Image> / WebSocket dene" onPress={run} disabled={action.busy} />
      {action.text ? <Status testID="networkChecksResult" text={action.text} busy={action.busy} /> : null}
    </Card>
  );
}
