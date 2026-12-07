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

type Outcome = { connected: boolean; detail: string };

// Bağlantı kurulamadı mı, yoksa kuruldu da cevap işe yaramadı mı? (<Image> hedefin
// HTML'ini çözemez, WebSocket düz HTTP cevabını kabul etmez: ikisi de bağlantı demek.)
const TLS_REFUSAL = /ssl|tls|certificate|pin|trust|handshake|secure connection|cancel|-999|-120[0-9]/i;

const short = (s: string) => s.replace(/\s+/g, ' ').slice(0, 160);

async function viaFetch(url: string): Promise<Outcome> {
  try {
    const r = await fetch(url);
    return { connected: true, detail: `HTTP ${r.status}` };
  } catch (e) {
    return { connected: false, detail: describeError(e) };
  }
}

async function viaAxios(url: string): Promise<Outcome> {
  try {
    const r = await axios.get<string>(url, { timeout: 20000, responseType: 'text', validateStatus: () => true });
    return { connected: true, detail: `HTTP ${r.status}` };
  } catch (e) {
    return { connected: false, detail: describeError(e) };
  }
}

async function viaImage(url: string): Promise<Outcome> {
  try {
    await Image.prefetch(`${url}?t=${Date.now()}`);
    return { connected: true, detail: 'indirildi' };
  } catch (e) {
    const detail = describeError(e);
    return { connected: !TLS_REFUSAL.test(detail), detail };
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
      if (detail) finish({ connected: !TLS_REFUSAL.test(detail), detail });
    };
    ws.onclose = (e) => {
      const detail = `kod ${e.code}: ${e.reason || 'sebep yok'}`;
      finish({ connected: !TLS_REFUSAL.test(e.reason ?? ''), detail });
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
      const lines: string[] = [];
      let passed = 0;
      for (const [name, check] of CHECKS) {
        const pinned = await check(TARGET_URL);
        const other = await check(UNPINNED_URL);
        const ok = pinned.connected && !other.connected;
        if (ok) passed++;
        lines.push(
          `${ok ? '✅' : '❌'} ${name}\n` +
            `   pinli: ${pinned.connected ? 'bağlandı' : 'BAĞLANAMADI'} (${short(pinned.detail)})\n` +
            `   pinsiz: ${other.connected ? 'BAĞLANDI' : 'reddedildi'} (${short(other.detail)})`,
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
