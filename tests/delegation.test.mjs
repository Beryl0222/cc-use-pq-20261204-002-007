import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { bundle, materialize } from '../dist/delivery/bundle.js';
import { verifyBundle } from '../dist/delivery/verify.js';
import { canonical, fileSha, sha } from '../dist/episode/inputs.js';
import { current, unresolved } from '../dist/review/state.js';
import { readFilters, worklist } from '../dist/review/worklist.js';
import { Journal } from '../dist/storage/journal.js';
import {
  applyAuthority, challenge, confirm, delegate, journalWithRegistry, makeParties,
  registryFrom, registryFile, revoke, sample, temporary,
} from './support.mjs';

function prepare(test, overrides = {}) {
  const root = temporary(test);
  const parties = makeParties();
  const registry = registryFrom(parties);
  const store = journalWithRegistry(test, root, registry);
  const input = sample();
  input.track.body = input.track.body.replace('waybell', 'silver bell');
  input.profile.terms = input.profile.terms
    .map(term => ({ ...term, level: 'review' }));
  Object.assign(input.profile, overrides);
  const imported = store.commit(
    { request: 'import', expected: null, operation: { kind: 'replace', data: input } },
    1_500,
  );
  const version = current(store.load());
  const finding = version.inspection.findings.find(item => item.code === 'forbidden_term' && item.scene === 'inn');
  assert.ok(finding, '需要一条 inn 场景的术语例外问题');
  const cueId = finding.cues[0];
  const cue = version.input.track.cues.find(item => item.id === cueId);
  return {
    root, parties, registry, store, input,
    revisionId: imported.receipt.revision,
    finding,
    cueId,
    cueText: cue.lines.join('\n'),
    registryPath: registryFile(join(root, 'registry.json'), [parties.issuer, parties.dialect, parties.daily]),
  };
}

test('delegation scope binds locale, scenes and issue kinds; out-of-scope confirmations stay ineligible', t => {
  const { store, parties, revisionId, finding, cueId, cueText } = prepare(t);
  const narrow = delegate(parties, {
    delegation: 'dlg-dock',
    scope: { locale: 'en', scenes: ['dock'], issueKinds: ['dialect'] },
  });
  applyAuthority(store, 'delegate', narrow, 'dlg-dock', 1_600);
  // 委托只覆盖 dock 场景与 dialect 问题；inn/proper_name 的确认不能用它放行。
  const wrongScope = confirm(parties, revisionId, finding, cueId, cueText, 'inn', {
    confirmation: 'cfm-wrong',
    delegation: 'dlg-dock',
    issueKind: 'proper_name',
  });
  applyAuthority(store, 'confirm', wrongScope, 'cfm-wrong', 2_000);
  assert.equal(unresolved(store.load(), 2_500).includes(finding.id), true);
  const broad = delegate(parties, { delegation: 'dlg-2', issuedAt: 1_700 });
  applyAuthority(store, 'delegate', broad, 'dlg-broad', 1_700);
  const record = confirm(parties, revisionId, finding, cueId, cueText, 'inn', {
    confirmation: 'cfm-ok',
    delegation: 'dlg-2',
  });
  applyAuthority(store, 'confirm', record, 'cfm-ok', 2_000);
  assert.deepEqual(unresolved(store.load(), 2_500), []);
  const french = delegate(parties, {
    delegation: 'dlg-fr',
    scope: { locale: 'fr', scenes: [], issueKinds: ['dialect', 'proper_name'] },
  });
  assert.throws(() => applyAuthority(store, 'delegate', french, 'dlg-fr', 1_800), { code: 'authority_mismatch' });
});

test('a confirmation must be signed by the delegated vendor and bind exact cue text and revision', t => {
  const { store, parties, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  // 日常对白受托方没有该委托的密钥身份，公钥与登记身份不符，核验失败。
  const forged = confirm(
    { ...parties, dialect: { ...parties.daily, name: parties.dialect.name } },
    revisionId, finding, cueId, cueText, 'inn',
  );
  assert.throws(() => applyAuthority(store, 'confirm', forged, 'cfm-forged', 2_000), { code: 'bad_signature' });
  // 确切文本被改动：入册成功但资格评估指出文本不符，不能放行。
  const altered = confirm(parties, revisionId, finding, cueId, cueText + '?', 'inn', {
    confirmation: 'cfm-altered',
  });
  applyAuthority(store, 'confirm', altered, 'cfm-altered', 2_100);
  assert.equal(unresolved(store.load(), 2_500).includes(finding.id), true);
  const state = store.load();
  assert.equal(state.authority.confirmations.length, 1);
});

test('duplicate signed confirmations are recorded once and never advance the generation', t => {
  const { store, parties, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  const envelope = confirm(parties, revisionId, finding, cueId, cueText, 'inn');
  const first = applyAuthority(store, 'confirm', envelope, 'cfm-1', 2_000);
  assert.equal(first.replay, false);
  const generationAfterFirst = store.load().generation;
  const again = applyAuthority(store, 'confirm', envelope, 'cfm-1-repeat', 2_000);
  assert.equal(again.replay, true);
  assert.equal(again.receipt.authority, first.receipt.authority);
  assert.equal(store.load().generation, generationAfterFirst);
  assert.equal(store.load().authority.confirmations.length, 1);
  assert.equal(store.load().receipts.filter(item => item.kind === 'confirm').length, 1);
  // 工作清单把受托确认显示为已放行，并标明受托方与委托来源。
  const list = worklist(store.load(), readFilters({ statuses: ['waived'] }), 2_500);
  const item = list.items.find(row => row.issue.id === finding.id);
  assert.ok(item);
  assert.equal(item.status, 'waived');
  assert.equal(item.confirmation.vendor, parties.dialect.name);
  assert.equal(item.confirmation.delegation, 'dlg-1');
  assert.equal(item.decision, null);
});

test('a new revision invalidates prior confirmations even when finding IDs happen to match', t => {
  const { store, parties, input, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  applyAuthority(
    store, 'confirm',
    confirm(parties, revisionId, finding, cueId, cueText, 'inn'),
    'cfm-1', 2_000,
  );
  assert.deepEqual(unresolved(store.load(), 2_500), []);
  input.track.body = input.track.body.replace('the silver bell.', 'the waybell.');
  const next = store.commit(
    { request: 'new-draft', expected: store.load().generation, operation: { kind: 'replace', data: input } },
    4_000,
  );
  const state = store.load();
  const carried = current(state).inspection.findings.find(item => item.id === finding.id);
  assert.ok(carried, '同一问题标识在新稿中仍存在');
  assert.notEqual(next.receipt.revision, revisionId);
  assert.equal(state.authority.confirmations[0].revision, revisionId);
  assert.throws(
    () => store.commit(
      { request: 'deliver-stale', expected: state.generation, operation: { kind: 'deliver', format: 'vtt' } },
      4_500,
    ),
    { code: 'delivery_blocked' },
  );
});

test('revocation affects future issuance while an already released package stays verifiable', t => {
  const { root, store, parties, registryPath, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  applyAuthority(
    store, 'confirm',
    confirm(parties, revisionId, finding, cueId, cueText, 'inn'),
    'cfm-1', 2_000,
  );
  const release = store.commit(
    { request: 'release-before-revoke', expected: store.load().generation, operation: { kind: 'deliver', format: 'vtt' } },
    4_000,
  );
  const firstOutput = materialize(join(root, 'exports'), bundle(store.load(), release.receipt.delivery));
  applyAuthority(store, 'revoke', revoke(parties, { revokedAt: 5_000 }), 'rev-1', 5_000);
  const verified = verifyBundle(firstOutput, registryPath);
  assert.equal(verified.confirmations[0].eligible, true);
  assert.equal(verified.manifest.issuedAt, 4_000);
  assert.throws(
    () => store.commit(
      { request: 'release-after-revoke', expected: store.load().generation, operation: { kind: 'deliver', format: 'srt' } },
      6_000,
    ),
    { code: 'delivery_blocked' },
  );
  const again = materialize(join(root, 'exports'), bundle(store.load(), release.receipt.delivery));
  assert.equal(again, firstOutput);
});

test('a vendor scope challenge marks covered confirmations ineligible for future releases', t => {
  const { root, store, parties, registryPath, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  applyAuthority(
    store, 'confirm',
    confirm(parties, revisionId, finding, cueId, cueText, 'inn'),
    'cfm-1', 2_000,
  );
  const release = store.commit(
    { request: 'release-1', expected: store.load().generation, operation: { kind: 'deliver', format: 'vtt' } },
    2_500,
  );
  const firstOutput = materialize(join(root, 'exports-a'), bundle(store.load(), release.receipt.delivery));
  applyAuthority(
    store, 'challenge',
    challenge(parties, revisionId, { challengedAt: 3_000 }),
    'chg-1', 3_000,
  );
  const state = store.load();
  assert.equal(unresolved(state, 3_500).includes(finding.id), true);
  assert.throws(
    () => store.commit(
      { request: 'release-2', expected: state.generation, operation: { kind: 'deliver', format: 'vtt' } },
      3_500,
    ),
    { code: 'delivery_blocked' },
  );
  const verified = verifyBundle(firstOutput, registryPath);
  assert.equal(verified.confirmations[0].eligible, true);
  // 旧包在疑问发生前固化，快照不含该疑问，内容保持不变。
  assert.equal(verified.challenges, 0);
  // 新的工作区状态则记录了疑问，并使该确认对未来签发失效。
  assert.equal(store.load().authority.challenges.length, 1);
});

test('offline verification fails closed on unknown signers and tampered authorization bytes', t => {
  const { root, store, parties, registryPath, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  applyAuthority(
    store, 'confirm',
    confirm(parties, revisionId, finding, cueId, cueText, 'inn'),
    'cfm-1', 2_000,
  );
  const release = store.commit(
    { request: 'release', expected: store.load().generation, operation: { kind: 'deliver', format: 'vtt' } },
    4_000,
  );
  const output = materialize(join(root, 'exports'), bundle(store.load(), release.receipt.delivery));
  const partialRegistry = registryFile(join(root, 'partial.json'), [parties.issuer]);
  assert.throws(() => verifyBundle(output, partialRegistry), { code: 'unknown_signer' });
  const authPath = join(output, 'authorization.json');
  const bytes = readFileSync(authPath, 'utf8');
  const snapshot = JSON.parse(bytes);
  // 等长替换一个汉字，保持字节数不变以便走到指纹比对失败分支。
  snapshot.confirmations[0].reason = snapshot.confirmations[0].reason.replace('方', '另');
  writeFileSync(authPath, JSON.stringify(snapshot) + '\n');
  assert.throws(() => verifyBundle(output, registryPath), { code: 'release_file_hash' });
});

test('offline verification rejects a confirmation whose delegation is missing from the snapshot', t => {
  const { root, store, parties, registryPath, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  applyAuthority(
    store, 'confirm',
    confirm(parties, revisionId, finding, cueId, cueText, 'inn'),
    'cfm-1', 2_000,
  );
  const release = store.commit(
    { request: 'release', expected: store.load().generation, operation: { kind: 'deliver', format: 'vtt' } },
    4_000,
  );
  const output = materialize(join(root, 'exports'), bundle(store.load(), release.receipt.delivery));
  // 正常包先通过核验，再模拟快照丢失委托（签名仍有效但引用悬空）。
  assert.equal(verifyBundle(output, registryPath).confirmations[0].eligible, true);
  const authPath = join(output, 'authorization.json');
  const snapshot = JSON.parse(readFileSync(authPath, 'utf8'));
  snapshot.delegations = [];
  // 重新计算授权、交付标识与清单指纹，使哈希与身份检查通过，从而走到引用完整性检查。
  const authBytes = canonical(snapshot) + '\n';
  writeFileSync(authPath, authBytes);
  const report = JSON.parse(readFileSync(join(output, 'inspection.json'), 'utf8'));
  const format = 'vtt';
  const deliveryId = sha({
    revision: report.revision,
    format,
    decisions: report.decisions,
    request: report.request,
    issuedAt: 4_000,
    authority: snapshot,
  });
  const manifestPath = join(output, 'manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  manifest.delivery = deliveryId;
  manifest.files['authorization.json'] = { hash: fileSha(authBytes), bytes: Buffer.byteLength(authBytes) };
  writeFileSync(manifestPath, canonical(manifest) + '\n');
  assert.throws(() => verifyBundle(output, registryPath), { code: 'release_authority' });
});

test('a delegation can be ingested and replayed before any review material exists', t => {
  const root = temporary(t);
  const parties = makeParties();
  const store = journalWithRegistry(t, root, registryFrom(parties));
  const result = applyAuthority(store, 'delegate', delegate(parties), 'dlg-early', 1_000);
  assert.equal(result.replay, false);
  assert.equal(result.receipt.revision, null);
  const reopened = new Journal(join(root, 'workspace'), 'river-04', 'en', false, registryFrom(parties));
  const state = reopened.load();
  assert.equal(state.revisions.length, 0);
  assert.equal(state.authority.delegations.length, 1);
  assert.equal(state.generation, result.receipt.generation);
});

test('journal replay restores authority state and eligibility across processes', t => {
  const { root, store, parties, revisionId, finding, cueId, cueText } = prepare(t);
  applyAuthority(store, 'delegate', delegate(parties), 'dlg-1', 1_600);
  applyAuthority(
    store, 'confirm',
    confirm(parties, revisionId, finding, cueId, cueText, 'inn'),
    'cfm-1', 2_000,
  );
  const reopened = new Journal(join(root, 'workspace'), 'river-04', 'en', false, registryFrom(parties));
  const state = reopened.load();
  assert.equal(state.authority.confirmations.length, 1);
  assert.equal(state.authority.delegations[0].vendor, parties.dialect.name);
  assert.deepEqual(unresolved(state, 2_500), []);
});

test('internal editorial waivers keep working alongside the delegation path', t => {
  const { store, finding } = prepare(t);
  store.commit(
    {
      request: 'internal-waive',
      expected: store.load().generation,
      operation: {
        kind: 'decide',
        decision: {
          finding: finding.id,
          outcome: 'waive',
          reviewer: 'market-editor',
          reason: '内部可读性复核后放行',
        },
      },
    },
    2_000,
  );
  const release = store.commit(
    { request: 'internal-release', expected: store.load().generation, operation: { kind: 'deliver', format: 'srt' } },
    3_000,
  );
  assert.equal(release.receipt.delivery.length, 64);
  assert.equal(store.load().deliveries[0].authority.confirmations.length, 0);
});
