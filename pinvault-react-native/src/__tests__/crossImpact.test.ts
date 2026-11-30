// Cross-impact bridge state transitions across the RN TS layer:
// config update -> revocation event -> vault token wipe -> re-init.
import { beforeEach, describe, expect, it, jest } from '@jest/globals';

type Handler = (arg: unknown) => void;

interface NativeState {
  started: boolean;
  version: number;
  enrolled: boolean;
  clientCn: string | null;
  vaultTokens: Map<string, string>;
  vaultFiles: Map<string, { version: number; content: string }>;
  connectionListeners: Handler[];
  guardListeners: Handler[];
}

function createInitialState(): NativeState {
  return {
    started: false,
    version: 0,
    enrolled: false,
    clientCn: null,
    vaultTokens: new Map(),
    vaultFiles: new Map(),
    connectionListeners: [],
    guardListeners: [],
  };
}

let state: NativeState = createInitialState();

const emitConnection = (event: unknown) => {
  state.connectionListeners.forEach((h) => h(event));
};

const emitGuard = (requestId: string, operation: string) => {
  state.guardListeners.forEach((h) => h({ requestId, operation }));
};

const mockNative = {
  start: jest.fn(async (json: string) => {
    const parsed = JSON.parse(json) as { configApis?: Array<{ id: string }> };
    if (!parsed.configApis?.length) {
      throw Object.assign(new Error('config.configApis: must not be empty'), { code: 'E_INVALID_CONFIG' });
    }
    state.started = true;
    state.version = Math.max(state.version, 1);
    return { type: 'ready', version: state.version, nativeSecurityApplied: false };
  }),
  updateNow: jest.fn(async () => {
    state.version += 1;
    emitConnection({
      type: 'configUpdate',
      status: 'UPDATED',
      newVersion: state.version,
      deviceManufacturer: 'Test',
      deviceModel: 'RN-Bridge',
      failureReason: null,
    });
    return { type: 'updated', newVersion: state.version };
  }),
  currentVersion: jest.fn(async () => state.version),
  hostPinVersions: jest.fn(async () => ({ 'api.example.com': state.version })),
  fetch: jest.fn(async (json: string) => {
    if (!state.started) throw Object.assign(new Error('not started'), { code: 'E_NOT_STARTED' });
    const req = JSON.parse(json) as { url: string };
    return { status: 200, url: req.url, headers: {}, body: 'ok', bodyEncoding: 'utf8' };
  }),
  enrollForResult: jest.fn(async (token: string, _label: string | null) => {
    if (!token) return { type: 'refused', reason: 'INVALID_TOKEN', httpStatus: 401, serverError: null, message: 'bad' };
    state.enrolled = true;
    state.clientCn = 'PinVault Client: rn-cross-impact';
    return { type: 'enrolled', alreadyEnrolled: false, keySecurityLevel: 'TRUSTED_ENVIRONMENT' };
  }),
  isEnrolled: jest.fn(async () => state.enrolled),
  enrolledClientCN: jest.fn(async () => (state.enrolled ? state.clientCn : null)),
  unenroll: jest.fn(async (_label: string | null, wipeVaultFiles: boolean) => {
    state.enrolled = false;
    state.clientCn = null;
    if (wipeVaultFiles) state.vaultFiles.clear();
  }),
  setVaultToken: jest.fn(async (key: string, token: string | null) => {
    if (token === null) state.vaultTokens.delete(key);
    else state.vaultTokens.set(key, token);
  }),
  clearVaultTokens: jest.fn(async () => {
    const count = state.vaultTokens.size;
    state.vaultTokens.clear();
    return count;
  }),
  fetchFile: jest.fn(async (key: string, token: string | null) => {
    if (token !== null) state.vaultTokens.set(key, token);
    const activeToken = state.vaultTokens.get(key);
    if (!state.enrolled || !activeToken) {
      return {
        type: 'failed',
        key,
        reason: activeToken ? 'HTTP 403 reenroll_required' : 'HTTP 401 token_required',
        code: activeToken ? 'http_403' : 'http_401',
        exception: null,
      };
    }
    const nextVersion = (state.vaultFiles.get(key)?.version ?? 0) + 1;
    state.vaultFiles.set(key, { version: nextVersion, content: `secret-v${nextVersion}` });
    return { type: 'updated', key, version: nextVersion };
  }),
  loadFile: jest.fn(async (key: string) => state.vaultFiles.get(key)?.content ?? null),
  hasFile: jest.fn(async (key: string) => state.vaultFiles.has(key)),
  fileStatus: jest.fn(async (key: string) => (state.vaultFiles.has(key) ? 'AVAILABLE' : 'NOT_STORED')),
  answerGuard: jest.fn<(id: string, allowed: boolean) => void>(),
  onConnectionEvent: jest.fn((h: Handler) => {
    state.connectionListeners.push(h);
    return { remove: () => (state.connectionListeners = state.connectionListeners.filter((x) => x !== h)) };
  }),
  onGuardRequest: jest.fn((h: Handler) => {
    state.guardListeners.push(h);
    return { remove: () => (state.guardListeners = state.guardListeners.filter((x) => x !== h)) };
  }),
};

jest.mock('../NativePinVault', () => ({
  __esModule: true,
  get default() {
    return mockNative;
  },
}));

// eslint-disable-next-line import/first
import PinVault, {
  PinVaultError,
  type PinVaultConfig,
  type PinVaultConnectionEvent,
} from '../index';

const baseConfig = (withMtls: boolean, guard: PinVaultConfig['environmentGuard']): PinVaultConfig => ({
  configApis: [
    {
      id: 'sample-host',
      url: 'https://api.example.com:6651/',
      bootstrapPins: [{ hostname: 'api.example.com', sha256: ['a'.repeat(43) + '=', 'b'.repeat(43) + '='] }],
      signaturePublicKey: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
    },
    ...(withMtls
      ? [
          {
            id: 'sample-mtls',
            url: 'https://api.example.com:6652/',
            bootstrapPins: [{ hostname: 'api.example.com', sha256: ['a'.repeat(43) + '=', 'b'.repeat(43) + '='] }],
            signaturePublicKey: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
          },
        ]
      : []),
  ],
  vaultFiles: withMtls
    ? [{ key: 'sample-e2e', endpoint: 'api/v1/vault/sample-e2e', configApi: 'sample-mtls', accessPolicy: 'TOKEN_MTLS' }]
    : [],
  wipeVaultFilesOnRevocation: true,
  environmentGuard: guard,
});

const flush = () => new Promise((r) => setImmediate(r));

beforeEach(() => {
  jest.clearAllMocks();
  state = createInitialState();
});

describe('cross-impact RN bridge state transitions', () => {
  it('transitions cleanly across config update -> revocation event -> vault token wipe -> re-init', async () => {
    const seenEvents: PinVaultConnectionEvent[] = [];
    const pendingReactions: Promise<void>[] = [];

    const sub = PinVault.addConnectionListener((event) => {
      seenEvents.push(event);
      if (event.type === 'clientCertRenewal' && event.status === 'REENROLL_REQUIRED') {
        pendingReactions.push(
          (async () => {
            await PinVault.clearVaultTokens();
            await PinVault.unenroll(undefined, { wipeVaultFiles: true });
          })(),
        );
      }
    });

    // 1. Initial enrollment + start with mTLS block and guard v1
    await expect(PinVault.enrollForResult('enroll-tok-1')).resolves.toMatchObject({ type: 'enrolled' });
    const guardV1 = jest.fn(async () => true);
    await expect(PinVault.start(baseConfig(true, guardV1))).resolves.toEqual({
      type: 'ready',
      version: 1,
      nativeSecurityApplied: false,
    });
    expect(state.guardListeners).toHaveLength(1);

    // Fetch protected vault file with token in native memory
    await PinVault.setVaultToken('sample-e2e', 'vault-tok-1');
    await expect(PinVault.fetchFile('sample-e2e')).resolves.toEqual({
      type: 'updated',
      key: 'sample-e2e',
      version: 1,
    });
    await expect(PinVault.loadFile('sample-e2e')).resolves.toBe('secret-v1');
    await expect(PinVault.hasFile('sample-e2e')).resolves.toBe(true);

    // 2. Server-driven config update bumps version & emits configUpdate event
    await expect(PinVault.updateNow()).resolves.toEqual({ type: 'updated', newVersion: 2 });
    await expect(PinVault.currentVersion()).resolves.toBe(2);
    await expect(PinVault.hostPinVersions()).resolves.toEqual({ 'api.example.com': 2 });

    // 3. Server revokes identity -> REENROLL_REQUIRED -> listener wipes tokens & files
    emitConnection({
      type: 'clientCertRenewal',
      status: 'REENROLL_REQUIRED',
      notAfterEpochMs: 0,
      via: 'mtls',
      configApiId: 'sample-mtls',
      deviceManufacturer: 'Test',
      deviceModel: 'RN-Bridge',
      failureReason: 'reenroll_required',
    });
    await Promise.all(pendingReactions);

    expect(mockNative.clearVaultTokens).toHaveBeenCalledTimes(1);
    await expect(mockNative.clearVaultTokens.mock.results[0]!.value).resolves.toBe(1);
    expect(mockNative.unenroll).toHaveBeenCalledWith(null, true);
    await expect(PinVault.isEnrolled()).resolves.toBe(false);
    await expect(PinVault.enrolledClientCN()).resolves.toBeNull();
    await expect(PinVault.hasFile('sample-e2e')).resolves.toBe(false);
    await expect(PinVault.fileStatus('sample-e2e')).resolves.toBe('NOT_STORED');

    // Without token + enrollment, vault fetch is refused
    await expect(PinVault.fetchFile('sample-e2e')).resolves.toMatchObject({
      type: 'failed',
      key: 'sample-e2e',
      code: 'http_401',
    });

    // 4. Re-init after revocation: enroll with fresh token, restart with new guard, fetch vault again
    await expect(PinVault.enrollForResult('enroll-tok-2')).resolves.toMatchObject({ type: 'enrolled' });
    const guardV2 = jest.fn(async (op) => op !== 'UNLOCK_FILE');
    await expect(PinVault.start(baseConfig(true, guardV2))).resolves.toEqual({
      type: 'ready',
      version: 2,
      nativeSecurityApplied: false,
    });
    // Guard subscription was replaced, not duplicated
    expect(state.guardListeners).toHaveLength(1);
    emitGuard('g-unlock', 'UNLOCK_FILE');
    emitGuard('g-fetch', 'FETCH_FILE');
    await flush();
    expect(guardV1).not.toHaveBeenCalled();
    expect(mockNative.answerGuard).toHaveBeenCalledWith('g-unlock', false);
    expect(mockNative.answerGuard).toHaveBeenCalledWith('g-fetch', true);

    await expect(PinVault.fetchFile('sample-e2e', { token: 'vault-tok-2' })).resolves.toEqual({
      type: 'updated',
      key: 'sample-e2e',
      version: 1,
    });
    await expect(PinVault.loadFile('sample-e2e')).resolves.toBe('secret-v1');
    await expect(PinVault.fetch('https://api.example.com:6651/health')).resolves.toMatchObject({ ok: true, status: 200 });

    expect(seenEvents.map((e) => e.type)).toEqual(['configUpdate', 'clientCertRenewal']);
    sub.remove();
  });

  it('restores active guard and keeps bridge usable when re-init is refused natively', async () => {
    const activeGuard = jest.fn(async (op) => op === 'LOAD_FILE');
    await PinVault.start(baseConfig(false, activeGuard));

    // Refused re-init (empty configApis) rejects with E_INVALID_CONFIG
    await expect(PinVault.start({ configApis: [], environmentGuard: async () => false })).rejects.toBeInstanceOf(
      PinVaultError,
    );
    await expect(PinVault.start({ configApis: [], environmentGuard: async () => false })).rejects.toMatchObject({
      code: 'E_INVALID_CONFIG',
    });

    expect(state.guardListeners).toHaveLength(1);
    emitGuard('g-load', 'LOAD_FILE');
    emitGuard('g-init', 'INIT');
    await flush();
    expect(mockNative.answerGuard).toHaveBeenCalledWith('g-load', true);
    expect(mockNative.answerGuard).toHaveBeenCalledWith('g-init', false);
  });

  it('isolates multiple connection listeners across config updates and revocation', () => {
    const first: PinVaultConnectionEvent[] = [];
    const second: PinVaultConnectionEvent[] = [];
    const sub1 = PinVault.addConnectionListener((e) => first.push(e));
    const sub2 = PinVault.addConnectionListener((e) => second.push(e));

    const updateEvent: PinVaultConnectionEvent = {
      type: 'configUpdate',
      status: 'UPDATED',
      newVersion: 4,
      deviceManufacturer: 'Test',
      deviceModel: 'RN-Bridge',
      failureReason: null,
    };
    const revokeEvent: PinVaultConnectionEvent = {
      type: 'clientCertRenewal',
      status: 'REENROLL_REQUIRED',
      notAfterEpochMs: 0,
      via: 'mtls',
      configApiId: 'sample-mtls',
      deviceManufacturer: 'Test',
      deviceModel: 'RN-Bridge',
      failureReason: 'revoked',
    };

    emitConnection(updateEvent);
    sub1.remove();
    emitConnection(revokeEvent);
    sub2.remove();

    expect(first).toEqual([updateEvent]);
    expect(second).toEqual([updateEvent, revokeEvent]);
  });
});
