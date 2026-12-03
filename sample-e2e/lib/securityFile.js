// Elle yazılan güvenlik dosyası (pinvault_security.json) için ortak yardımcılar:
// B14 (dosyayla başlatma) ve B15 (dosyadaki yollar ve etiket) kullanır.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { expect } = require('@playwright/test');
const env = require('./env');

function readProps(file) {
  const props = {};
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const m = line.match(/^\s*([^#=\s][^=]*?)\s*=\s*(.*?)\s*$/);
    if (m) props[m[1]] = m[2];
  }
  return props;
}

const list = (value) => (value || '').split(',').map((s) => s.trim()).filter(Boolean);

/** Kod modundaki örnek uygulamanın kullandığı değerlerle, elle yazılmış gibi bir dosya. */
function handWrittenFile(p) {
  const ip = p['host.ip'];
  const signing = [...new Set([p['host.signingPublicKey'], ...list(p['host.signingPublicKeys'])].filter(Boolean))];
  const common = {
    signaturePublicKeys: signing,
    requiredSignatures: Number(p['host.requiredSignatures'] || 1),
    recoveryPublicKeys: list(p['host.recoveryPublicKeys']),
    clientCaPins: list(p['host.clientCaPin']),
    attestation: true,
    proofOfPossession: true,
  };
  const serverPins = { hostname: ip, sha256: [p['host.bootstrapPinPrimary'], p['host.bootstrapPinBackup']] };
  return {
    configApis: [
      {
        id: p['host.tlsScope'],
        url: `https://${ip}:${p['host.httpsPort']}/`,
        bootstrapPins: [serverPins],
        ...common,
        serverScope: p['host.tlsScope'],
      },
      {
        id: p['host.mtlsScope'],
        url: `https://${ip}:${p['host.mtlsPort']}/`,
        bootstrapPins: [serverPins, { hostname: `${ip}:${p['host.recoveryPort']}`, sha256: list(p['host.recoveryPins']) }],
        ...common,
        serverScope: p['host.mtlsScope'],
        enrollmentUrl: `https://${ip}:${p['host.httpsPort']}/`,
        renewalUrl: `https://${ip}:${p['host.recoveryPort']}/`,
        optional: true,
      },
    ],
  };
}

/** APK'nın (iOS'ta uygulama paketinin) içindeki pinvault_security.json ve kanıt satırı. */
function fileInApp() {
  if (env.PLATFORM === 'ios') {
    const inApp = fs.readFileSync(path.join(env.APP_ARTIFACT, 'pinvault_security.json'), 'utf8');
    const sealed = fs.readFileSync(path.join(env.APP_ARTIFACT, '_CodeSignature/CodeResources'), 'utf8');
    expect(sealed).toContain('pinvault_security.json');
    return { inApp, listing: `${path.basename(env.APP_ARTIFACT)}/pinvault_security.json (${inApp.length} bayt), _CodeSignature/CodeResources içinde` };
  }
  const unzipped = execFileSync('unzip', ['-l', env.APP_ARTIFACT], { encoding: 'utf8' });
  expect(unzipped).toContain('assets/pinvault_security.json');
  return {
    inApp: execFileSync('unzip', ['-p', env.APP_ARTIFACT, 'assets/pinvault_security.json'], { encoding: 'utf8' }),
    listing: unzipped.split('\n').filter((l) => l.includes('pinvault_security')).join('\n'),
  };
}

module.exports = { readProps, handWrittenFile, fileInApp };
