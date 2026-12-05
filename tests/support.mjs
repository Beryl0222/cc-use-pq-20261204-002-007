import { writeFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Journal } from '../dist/storage/journal.js';
import { readRequest } from '../dist/review/state.js';
import { generateKeyPair, registryFromPairs } from '../dist/delegation/keys.js';
import {
  signChallenge,
  signConfirmation,
  signDelegation,
  signRevocation,
} from '../dist/delegation/records.js';

export function sample() {
  return JSON.parse(readFileSync(new URL('../fixtures/river-04.json', import.meta.url), 'utf8'));
}

export function temporary(test) {
  const folder = mkdtempSync(join(tmpdir(), 'captions-'));
  test.after(() => rmSync(folder, { recursive: true, force: true }));
  return folder;
}

export function desk(test) {
  const root = temporary(test);
  const store = new Journal(join(root, 'workspace'), 'river-04', 'en', true);
  return { root, store };
}

export function submit(store, request, operation) {
  return store.commit(readRequest({ request, expected: store.load().generation, operation }), Date.now());
}

export function importTrack(store, data = sample(), request = 'import') {
  return submit(store, request, { kind: 'replace', data });
}

export function waive(store, finding, request = 'waive') {
  return submit(store, request, {
    kind: 'decide',
    decision: { finding, outcome: 'waive', reviewer: 'translator', reason: '口播字幕保持预告片的既定措辞' },
  });
}

/** 生成出片方签发人、方言/专名受托方与日常对白受托方三套密钥。 */
export function makeParties() {
  const issuer = generateKeyPair('issuer', 'studio-issuer');
  const dialect = generateKeyPair('vendor', 'dialect-house');
  const daily = generateKeyPair('vendor', 'daily-dialogue');
  return { issuer, dialect, daily };
}

export function registryFrom(parties) {
  return registryFromPairs([parties.issuer, parties.dialect, parties.daily]);
}

export function registryFile(path, parties) {
  writeFileSync(path, JSON.stringify(parties.length ? registryFromPairs(parties) : { schema: 1, keys: [] }));
  return path;
}

export function journalWithRegistry(test, root, registry) {
  return new Journal(join(root, 'workspace'), 'river-04', 'en', true, registry);
}

export function delegate(parties, overrides = {}) {
  const body = {
    delegation: 'dlg-1',
    issuer: parties.issuer.name,
    vendor: parties.dialect.name,
    episode: 'river-04',
    scope: { locale: 'en', scenes: [], issueKinds: ['dialect', 'proper_name'] },
    issuedAt: 1_000,
    ...overrides,
  };
  return signDelegation(parties.issuer.privateKey, body);
}

export function confirm(parties, revisionId, finding, cue, cueText, scene, overrides = {}) {
  const body = {
    confirmation: overrides.confirmation ?? 'cfm-1',
    delegation: 'dlg-1',
    vendor: parties.dialect.name,
    revision: revisionId,
    finding: finding.id,
    cue,
    cueText,
    scene,
    issueKind: 'proper_name',
    evidence: { source: finding.evidence?.source?.[0] ?? '剧本原文', reference: '术语表例外清单' },
    outcome: 'waive',
    reason: '方言用法已经受托方语言顾问确认',
    confirmedAt: 2_000,
    ...overrides,
  };
  return signConfirmation(parties.dialect.privateKey, body);
}

export function revoke(parties, overrides = {}) {
  const body = {
    revocation: 'rev-1',
    delegation: 'dlg-1',
    issuer: parties.issuer.name,
    reason: '受托合同终止，撤回例外放行权限',
    revokedAt: 5_000,
    ...overrides,
  };
  return signRevocation(parties.issuer.privateKey, body);
}

export function challenge(parties, revisionId, overrides = {}) {
  const body = {
    challenge: 'chg-1',
    delegation: 'dlg-1',
    vendor: parties.dialect.name,
    revision: revisionId,
    scene: null,
    issueKind: null,
    reason: '拿不到该镜头的语境证据，无法确认例外是否在委托范围内',
    challengedAt: 3_000,
    ...overrides,
  };
  return signChallenge(parties.dialect.privateKey, body);
}

export function applyAuthority(store, kind, envelope, requestId, clock = Date.now()) {
  return store.commit(
    readRequest({ request: requestId, expected: store.load().generation, operation: { kind, envelope } }),
    clock,
  );
}
