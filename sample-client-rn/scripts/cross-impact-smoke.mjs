#!/usr/bin/env node
// React Native Web <-> Mobile Cross-Impact Smoke Driver (zero external npm deps).
//
// Talks to sample-host's management API (default https://localhost:6655) and
// drives sample-client-rn on Android via adb + UI Automator to verify:
//   1. Init ready ("Hazır — config vN") + PinVault.fetch & RN fetch
//   2. Web/Server pin rotation -> RN picks up new config version
//   3. Web/Server wrong pin -> RN rejects -> Server fixes pin -> RN recovers
//   4. mTLS enrollment via token -> mTLS request succeeds -> Server revokes identity -> RN mTLS fails -> cleanup
//   5. Public vault file upload v1 -> RN fetches -> v2 -> RN updates
//   6. Restores server baseline in finally
//
// Usage:
//   node scripts/cross-impact-smoke.mjs
//
// Environment overrides:
//   PINVAULT_MGMT_URL      (default: https://localhost:<HOST_MANAGEMENT_TLS_PORT|6655>)
//   PINVAULT_API_KEY       (default: sample-host/.env API_KEY)
//   PINVAULT_TLS_SCOPE     (default: sample-host.properties host.tlsScope or default-tls)
//   PINVAULT_MTLS_SCOPE    (default: sample-host.properties host.mtlsScope or sample-mtls)
//   PINVAULT_TARGET_HOST   (default: sample-host.properties target.host or sample-host/.env TARGET_HOST)
//   RN_APP_ID              (default: com.example.sampleclientrn)
//   ANDROID_SERIAL         (default: first connected adb device)
//   ADB                    (default: adb from ANDROID_HOME / PATH)
'use strict';

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RN_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(RN_ROOT, '..');
const HOST_DIR = path.resolve(process.env.PINVAULT_HOST_DIR || path.join(REPO_ROOT, 'sample-host'));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function readKeyValueFile(file) {
  const out = {};
  if (!fs.existsSync(file)) return out;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue;
    const m = trimmed.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.*)$/);
    if (m) out[m[1]] = m[2].replace(/^["']|["']$/g, '').trim();
  }
  return out;
}

const hostEnv = readKeyValueFile(path.join(HOST_DIR, '.env'));
const props = readKeyValueFile(process.env.SAMPLE_HOST_PROPS || path.join(RN_ROOT, 'sample-host.properties'));

const MGMT_URL = (
  process.env.PINVAULT_MGMT_URL ||
  `https://localhost:${hostEnv.HOST_MANAGEMENT_TLS_PORT || '6655'}`
).replace(/\/+$/, '');
const API_KEY = process.env.PINVAULT_API_KEY || process.env.E2E_API_KEY || hostEnv.API_KEY || '';
const TLS_SCOPE = process.env.PINVAULT_TLS_SCOPE || props['host.tlsScope'] || 'default-tls';
const MTLS_SCOPE = process.env.PINVAULT_MTLS_SCOPE || props['host.mtlsScope'] || 'sample-mtls';
const TARGET_HOST =
  process.env.PINVAULT_TARGET_HOST || props['target.host'] || hostEnv.TARGET_HOST || 'www.example.com';
const APP_ID = process.env.RN_APP_ID || 'com.example.sampleclientrn';

function resolveAdb() {
  if (process.env.ADB) return process.env.ADB;
  const candidates = [
    process.env.ANDROID_HOME && path.join(process.env.ANDROID_HOME, 'platform-tools/adb'),
    process.env.ANDROID_SDK_ROOT && path.join(process.env.ANDROID_SDK_ROOT, 'platform-tools/adb'),
    path.join(os.homedir(), 'Library/Android/sdk/platform-tools/adb'),
    path.join(os.homedir(), 'Android/Sdk/platform-tools/adb'),
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || 'adb';
}

const ADB = resolveAdb();

function adbRaw(args, opts = {}) {
  return execFileSync(ADB, args, {
    encoding: 'utf8',
    timeout: 60_000,
    maxBuffer: 32 * 1024 * 1024,
    ...opts,
  });
}

// ── UI Automator XML parser (mirrors sample-e2e/lib/android.js) ─────────────

function unescapeXml(s) {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

const ATTR = /([\w:-]+)=(?:"([^"]*)"|'([^']*)')/g;
const NODE = /<node\b((?:\s+[\w:-]+=(?:"[^"]*"|'[^']*'))*)\s*\/?>/g;

function parseNodes(xml) {
  const nodes = [];
  let m;
  NODE.lastIndex = 0;
  while ((m = NODE.exec(xml))) {
    const attrs = {};
    for (const a of m[1].matchAll(ATTR)) {
      attrs[a[1]] = unescapeXml(a[2] !== undefined ? a[2] : a[3]);
    }
    const b = (attrs.bounds || '').match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/);
    nodes.push({
      id: attrs['resource-id'] || '',
      text: attrs.text || '',
      desc: attrs['content-desc'] || '',
      enabled: attrs.enabled === 'true',
      bounds: b ? b.slice(1).map(Number) : null,
    });
  }
  return nodes;
}

class AndroidDriver {
  constructor(serial) {
    this.serial = serial;
    this._screen = null;
  }

  static connected() {
    return adbRaw(['devices'])
      .split('\n')
      .slice(1)
      .map((line) => line.trim().split(/\s+/))
      .filter((parts) => parts[1] === 'device')
      .map((parts) => parts[0]);
  }

  adb(args, opts) {
    return adbRaw(['-s', this.serial, ...args], opts);
  }

  shell(command, opts) {
    return this.adb(['shell', command], opts);
  }

  clearApp(pkg = APP_ID) {
    this.shell(`pm clear ${pkg}`);
  }

  startApp(pkg = APP_ID) {
    this.shell(`am force-stop ${pkg}`);
    return this.shell(`am start -W -n ${pkg}/.MainActivity`);
  }

  screenSize() {
    if (!this._screen) {
      const m = this.shell('wm size').match(/(\d+)x(\d+)/);
      if (!m) throw new Error('Could not read screen size via wm size');
      this._screen = { width: Number(m[1]), height: Number(m[2]) };
    }
    return this._screen;
  }

  swipeVertical(direction = 'down', fraction = 0.4, durationMs = 300) {
    const { width, height } = this.screenSize();
    const x = Math.round(width / 2);
    const delta = Math.round(height * fraction);
    const [from, to] =
      direction === 'down'
        ? [Math.round(height * 0.55), Math.round(height * 0.55) - delta]
        : [Math.round(height * 0.25), Math.round(height * 0.25) + delta];
    this.shell(`input swipe ${x} ${from} ${x} ${to} ${durationMs}`);
  }

  uiNodes() {
    let lastError;
    for (let attempt = 0; attempt < 6; attempt++) {
      if (attempt > 0) sleepSync(500);
      try {
        const xml = this.shell(
          'rm -f /sdcard/pv-rn-smoke-ui.xml; uiautomator dump /sdcard/pv-rn-smoke-ui.xml >/dev/null 2>&1; cat /sdcard/pv-rn-smoke-ui.xml 2>/dev/null',
        );
        if (xml.includes('<hierarchy')) return parseNodes(xml);
        lastError = new Error('Empty UI Automator dump');
      } catch (e) {
        lastError = e;
      }
    }
    throw lastError;
  }

  findNode(testId, fallbackText) {
    const nodes = this.uiNodes();
    return (
      nodes.find((n) => (n.id === testId || n.id.endsWith(`:id/${testId}`)) && n.bounds) ||
      (fallbackText ? nodes.find((n) => (n.text === fallbackText || n.desc === fallbackText) && n.bounds) : null) ||
      null
    );
  }

  tapCenter([x1, y1, x2, y2]) {
    this.shell(`input tap ${Math.round((x1 + x2) / 2)} ${Math.round((y1 + y2) / 2)}`);
  }

  imeShown() {
    return /mInputShown=true/.test(this.shell('dumpsys input_method'));
  }

  hideIme() {
    for (let i = 0; i < 3 && this.imeShown(); i++) {
      this.shell('input keyevent KEYCODE_BACK');
      sleepSync(350);
    }
  }

  typeText(text) {
    if (!/^[A-Za-z0-9_.-]+$/.test(text)) {
      throw new Error(`Token contains characters unsafe for adb input text: ${text}`);
    }
    this.shell(`input text ${text}`);
  }

  async waitForNode(testId, predicate = () => true, { timeoutMs = 45_000, what = testId, fallbackText } = {}) {
    const deadline = Date.now() + timeoutMs;
    let lastNode = null;
    while (Date.now() < deadline) {
      lastNode = this.findNode(testId, fallbackText);
      if (lastNode && predicate(lastNode)) return lastNode;
      await sleep(500);
    }
    const observed = lastNode ? JSON.stringify({ text: lastNode.text, desc: lastNode.desc, enabled: lastNode.enabled }) : 'not found';
    throw new Error(`Timed out waiting for ${what} (${timeoutMs}ms). Last state: ${observed}`);
  }

  async tapControl(testId, fallbackText, { scrollAttempts = 4 } = {}) {
    for (let i = 0; i <= scrollAttempts; i++) {
      const node = this.findNode(testId, fallbackText);
      if (node && node.enabled) {
        this.tapCenter(node.bounds);
        return;
      }
      if (i < scrollAttempts) {
        this.swipeVertical('down', 0.35);
        await sleep(300);
      }
    }
    const node = this.findNode(testId, fallbackText);
    if (!node) throw new Error(`Control not found: ${testId} (${fallbackText || ''})`);
    if (!node.enabled) throw new Error(`Control disabled: ${testId}`);
    this.tapCenter(node.bounds);
  }
}

// ── sample-host management API client (supports https://...:6655 self-signed) ──

function mgmtRequest(pathname, { method = 'GET', json, rawBody, headers: extraHeaders = {} } = {}) {
  const url = new URL(MGMT_URL + pathname);
  const isHttps = url.protocol === 'https:';
  const transport = isHttps ? https : http;
  const headers = { ...extraHeaders };
  if (API_KEY) headers['X-API-Key'] = API_KEY;

  let payload;
  if (json !== undefined) {
    payload = Buffer.from(JSON.stringify(json), 'utf8');
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = String(payload.length);
  } else if (rawBody !== undefined) {
    payload = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
    if (!headers['Content-Type']) headers['Content-Type'] = 'application/octet-stream';
    headers['Content-Length'] = String(payload.length);
  }

  return new Promise((resolve, reject) => {
    const req = transport.request(
      {
        hostname: url.hostname,
        port: url.port || (isHttps ? 443 : 80),
        path: url.pathname + url.search,
        method,
        headers,
        ...(isHttps ? { rejectUnauthorized: false } : {}),
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed;
          try {
            parsed = text ? JSON.parse(text) : null;
          } catch {
            parsed = null;
          }
          resolve({ status: res.statusCode ?? 0, text, json: parsed });
        });
      },
    );
    req.setTimeout(15_000, () => req.destroy(new Error(`Management API timeout: ${method} ${pathname}`)));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function mgmtJson(pathname, opts = {}) {
  const res = await mgmtRequest(pathname, opts);
  if (res.status >= 300) {
    throw new Error(`${opts.method || 'GET'} ${pathname} -> HTTP ${res.status}: ${res.text}`);
  }
  return res.json;
}

function randomPin() {
  return crypto.randomBytes(32).toString('base64');
}

function assertMatch(actual, pattern, label) {
  if (pattern instanceof RegExp ? !pattern.test(actual) : !String(actual).includes(pattern)) {
    throw new Error(`${label}: expected ${pattern}, got ${JSON.stringify(actual)}`);
  }
}

async function replaceHostPins(scope, hostname, sha256, { liveCheckOverride } = {}) {
  const current = await mgmtJson(`/api/v1/config/${encodeURIComponent(scope)}`);
  const nextPins = (current.pins || []).map((entry) =>
    entry.hostname === hostname
      ? {
          hostname,
          sha256,
          forceUpdate: !!entry.forceUpdate,
          mtls: !!entry.mtls,
          ...(entry.clientCertVersion != null ? { clientCertVersion: entry.clientCertVersion } : {}),
        }
      : entry,
  );
  if (!nextPins.some((p) => p.hostname === hostname)) {
    nextPins.push({ hostname, sha256, forceUpdate: false, mtls: false });
  }
  const q = new URLSearchParams({ configApiId: scope });
  if (liveCheckOverride) q.set('liveCheckOverride', liveCheckOverride);
  return mgmtJson(`/api/v1/certificate-config?${q.toString()}`, {
    method: 'PUT',
    json: {
      version: 0,
      pins: nextPins,
      forceUpdate: !!current.forceUpdate,
      trustRoots: current.trustRoots || [],
    },
  });
}

async function restoreBaseline(scope, baseline) {
  const pins = (baseline.pins || []).map((p) => ({ ...p, forceUpdate: false }));
  const q = new URLSearchParams({ configApiId: scope, liveCheckOverride: 'rn-smoke-teardown' });
  await mgmtJson(`/api/v1/certificate-config?${q.toString()}`, {
    method: 'PUT',
    json: {
      version: 0,
      pins,
      forceUpdate: false,
      trustRoots: baseline.trustRoots || [],
    },
  });
  await mgmtRequest(`/api/v1/certificate-config/clear-force?configApiId=${encodeURIComponent(scope)}`, {
    method: 'POST',
  });
}

async function releaseDeviceCerts(deviceUid) {
  const certs = (await mgmtJson('/api/v1/client-certs')) || [];
  for (const c of certs) {
    if (c.deviceUid === deviceUid) {
      if (!c.revoked) {
        await mgmtRequest(`/api/v1/client-certs/${encodeURIComponent(c.id)}`, { method: 'DELETE' });
      }
      await mgmtRequest(`/api/v1/client-certs/${encodeURIComponent(c.id)}/forget`, { method: 'POST' });
    }
  }
}

async function retireClientId(clientId) {
  await mgmtRequest(`/api/v1/client-certs/${encodeURIComponent(clientId)}`, { method: 'DELETE' }).catch(() => {});
  await mgmtRequest(`/api/v1/client-certs/${encodeURIComponent(clientId)}/forget`, { method: 'POST' }).catch(() => {});
}

// ── Smoke suite ─────────────────────────────────────────────────────────────

async function main() {
  if (!API_KEY) {
    throw new Error('PINVAULT_API_KEY (or sample-host/.env API_KEY) is required');
  }
  const connected = AndroidDriver.connected();
  const serial = process.env.ANDROID_SERIAL || connected[0];
  if (!serial) {
    throw new Error('No connected Android device/emulator found (set ANDROID_SERIAL)');
  }

  const device = new AndroidDriver(serial);
  const health = await mgmtRequest('/health');
  if (health.status !== 200) {
    throw new Error(`sample-host management API unhealthy at ${MGMT_URL}: HTTP ${health.status}`);
  }

  console.log(`RN cross-impact smoke: device=${serial}, mgmt=${MGMT_URL}, tlsScope=${TLS_SCOPE}, mtlsScope=${MTLS_SCOPE}, target=${TARGET_HOST}`);

  const baselineConfig = await mgmtJson(`/api/v1/config/${encodeURIComponent(TLS_SCOPE)}`);
  const targetEntry = (baselineConfig.pins || []).find((p) => p.hostname === TARGET_HOST);
  if (!targetEntry || !Array.isArray(targetEntry.sha256) || targetEntry.sha256.length < 2) {
    throw new Error(`Scope ${TLS_SCOPE} has no valid baseline pin entry for ${TARGET_HOST}`);
  }
  const baselineTargetPins = [...targetEntry.sha256];
  const existingVault = ((await mgmtJson(`/api/v1/config-apis/${encodeURIComponent(TLS_SCOPE)}/vault`)) || []).some(
    (f) => f.key === 'sample-flags',
  );

  const clientId = `rn-smoke-${Date.now()}`;

  try {
    // 1) Init ready + PinVault.fetch & RN fetch
    console.log('[1/5] Init ready + PinVault.fetch & RN fetch...');
    device.clearApp(APP_ID);
    device.startApp(APP_ID);

    const status0 = await device.waitForNode('statusView', (n) => /Hazır — config v\d+/.test(n.text));
    const v0 = Number(status0.text.match(/Hazır — config v(\d+)/)[1]);
    console.log(`      ready at config v${v0}`);

    await device.tapControl('pinnedButton', 'Pinli istek gönder');
    const pinFetchRes = await device.waitForNode('resultView', (n) => /Pinli bağlantı kuruldu — HTTP [234]\d\d/.test(n.text));
    assertMatch(pinFetchRes.text, 'Pinli bağlantı kuruldu — HTTP ', 'PinVault.fetch');

    await device.tapControl('globalFetchButton', 'React Native fetch ile dene');
    const rnFetchRes = await device.waitForNode('resultView', (n) => /RN fetch başarılı — HTTP [234]\d\d/.test(n.text));
    assertMatch(rnFetchRes.text, 'RN fetch başarılı — HTTP ', 'RN global fetch');

    // 2) Web/Server pin rotation -> RN picks up new config version
    console.log('[2/5] Server pin rotation -> RN updateNow() picks up new config version...');
    const backupPin = randomPin();
    await replaceHostPins(TLS_SCOPE, TARGET_HOST, [...baselineTargetPins, backupPin]);

    await device.tapControl('refreshButton', "Config'i şimdi yenile");
    const rotRes = await device.waitForNode('resultView', (n) => /Yeni config uygulandı: v\d+/.test(n.text));
    const v1 = Number(rotRes.text.match(/Yeni config uygulandı: v(\d+)/)[1]);
    if (!(v1 > v0)) throw new Error(`Expected rotated version > ${v0}, got ${v1}`);
    await device.waitForNode('statusView', (n) => n.text.includes(`config v${v1}`));

    await device.tapControl('pinnedButton', 'Pinli istek gönder');
    await device.waitForNode('resultView', (n) => /Pinli bağlantı kuruldu — HTTP [234]\d\d/.test(n.text));
    console.log(`      rotated to v${v1} and stayed connected`);

    // 3) Web/Server wrong pin -> RN rejects -> Server fixes pin -> RN recovers
    console.log('[3/5] Server wrong pin -> RN rejects -> Server restores pin -> RN auto-recovers...');
    await replaceHostPins(TLS_SCOPE, TARGET_HOST, [randomPin(), randomPin()], {
      liveCheckOverride: 'rn-cross-impact-wrong-pin',
    });

    await device.tapControl('refreshButton', "Config'i şimdi yenile");
    const wrongRes = await device.waitForNode('resultView', (n) => /Yeni config uygulandı: v\d+/.test(n.text));
    const v2 = Number(wrongRes.text.match(/Yeni config uygulandı: v(\d+)/)[1]);
    if (!(v2 > v1)) throw new Error(`Expected wrong-pin version > ${v1}, got ${v2}`);

    await device.tapControl('pinnedButton', 'Pinli istek gönder');
    await device.waitForNode('resultView', (n) => /Pinli istek reddedildi/.test(n.text));

    await replaceHostPins(TLS_SCOPE, TARGET_HOST, baselineTargetPins);
    await device.tapControl('pinnedButton', 'Pinli istek gönder');
    await device.waitForNode('resultView', (n) => /Pinli bağlantı kuruldu — HTTP [234]\d\d/.test(n.text));
    const recoveredStatus = await device.waitForNode(
      'statusView',
      (n) => {
        const m = n.text.match(/Hazır — config v(\d+)/);
        return m && Number(m[1]) > v2;
      },
    );
    console.log(`      auto-recovered (${recoveredStatus.text.trim()})`);

    // 4) mTLS enrollment via token -> mTLS request succeeds -> Server revokes identity -> RN mTLS fails -> cleanup
    console.log('[4/5] mTLS enroll -> mTLS request -> server revoke -> mTLS fails -> unenroll...');
    await device.tapControl('tab-mtls', 'mTLS');
    const devNode = await device.waitForNode('mtlsDeviceIdView', (n) => /Cihaz ID:\s*[A-Za-z0-9_.:-]+/.test(n.text));
    const deviceId = devNode.text.replace(/^Cihaz ID:\s*/, '').trim();
    if (!deviceId || deviceId === '?' || deviceId === '…') {
      throw new Error(`Invalid deviceId read from mtlsDeviceIdView: ${devNode.text}`);
    }

    await releaseDeviceCerts(deviceId);
    const minted = await mgmtJson('/api/v1/enrollment-tokens/generate', {
      method: 'POST',
      json: { clientId, deviceUid: deviceId },
    });
    if (!minted?.token) throw new Error('Failed to generate enrollment token');

    const tokenField = await device.waitForNode('tokenInput');
    device.tapCenter(tokenField.bounds);
    await sleep(300);
    device.typeText(minted.token);
    device.hideIme();

    await device.tapControl('enrollButton', 'Kayıt ol');
    await device.waitForNode('enrollStateView', (n) => n.text.includes(`CN=PinVault Client: ${clientId}`), {
      timeoutMs: 60_000,
    });
    await device.waitForNode('mtlsResultView', (n) => /Kayıt başarılı/.test(n.text));

    await device.tapControl('mtlsRequestButton', 'mTLS isteği gönder');
    await device.waitForNode('mtlsResultView', (n) => /mTLS isteği başarılı — HTTP 200/.test(n.text));

    await mgmtJson(`/api/v1/client-certs/${encodeURIComponent(clientId)}`, { method: 'DELETE' });
    await device.tapControl('mtlsRequestButton', 'mTLS isteği gönder');
    const revokedRes = await device.waitForNode(
      'mtlsResultView',
      (n) => /HTTP 403|mTLS isteği başarısız/.test(n.text) && !/HTTP 200/.test(n.text),
    );
    console.log(`      revoked mTLS outcome: ${revokedRes.text.split('\n')[0]}`);

    await device.tapControl('unenrollButton', 'Kaydı sil');
    await device.waitForNode('enrollStateView', (n) => n.text.includes('Kayıtlı değil'));

    // 5) Public vault file upload v1 -> RN fetches -> v2 -> RN updates
    console.log('[5/5] Vault sample-flags v1 -> RN fetches -> v2 -> RN updates...');
    await device.tapControl('tab-main', 'Ana');
    await device.waitForNode('statusView', (n) => /Hazır — config v\d+/.test(n.text));
    await device.tapControl('tab-vault', 'Vault');

    const vaultPath = `/api/v1/config-apis/${encodeURIComponent(TLS_SCOPE)}/vault/sample-flags`;
    const stamp = Date.now();
    const v1Payload = JSON.stringify({ smoke: 'v1', ts: stamp });
    const up1 = await mgmtJson(`${vaultPath}?policy=public`, { method: 'PUT', rawBody: v1Payload });
    const vaultV1 = Number(up1.version);

    await device.tapControl('fetchPublicButton', 'sample-flags indir');
    await device.waitForNode('vaultResultView', (n) => n.text.includes(`sample-flags v${vaultV1} indirildi`));
    await device.tapControl('openPublicButton', 'sample-flags aç');
    const c1 = await device.waitForNode('vaultContentView', (n) => n.text.includes('"smoke":"v1"'));
    assertMatch(c1.text, v1Payload, 'vault v1 content');

    const v2Payload = JSON.stringify({ smoke: 'v2', ts: stamp });
    const up2 = await mgmtJson(`${vaultPath}?policy=public`, { method: 'PUT', rawBody: v2Payload });
    const vaultV2 = Number(up2.version);
    if (!(vaultV2 > vaultV1)) throw new Error(`Expected vault v2 > ${vaultV1}, got ${vaultV2}`);

    await device.tapControl('fetchPublicButton', 'sample-flags indir');
    await device.waitForNode('vaultResultView', (n) => n.text.includes(`sample-flags v${vaultV2} indirildi`));
    await device.tapControl('openPublicButton', 'sample-flags aç');
    const c2 = await device.waitForNode('vaultContentView', (n) => n.text.includes('"smoke":"v2"'));
    assertMatch(c2.text, v2Payload, 'vault v2 content');

    console.log(`ALL 5 RN CROSS-IMPACT SMOKE CHECKS PASSED (vault v${vaultV1} -> v${vaultV2}).`);
  } finally {
    console.log('Restoring server baseline...');
    await retireClientId(clientId);
    if (!existingVault) {
      await mgmtRequest(`/api/v1/config-apis/${encodeURIComponent(TLS_SCOPE)}/vault/sample-flags`, {
        method: 'DELETE',
      }).catch(() => {});
    }
    await restoreBaseline(TLS_SCOPE, baselineConfig).catch((e) => {
      console.error('Failed to restore baseline:', e);
    });
  }
}

main().catch((err) => {
  console.error('CROSS-IMPACT SMOKE FAILED:', err);
  process.exit(1);
});
