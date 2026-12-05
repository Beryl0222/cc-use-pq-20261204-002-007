import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { sample } from './support.mjs';

const folder = mkdtempSync(join(tmpdir(), 'caption-release-'));
const root = join(folder, 'workspace');
const exportsDir = join(folder, 'exports');
const scope = [root, 'river-04', 'en'];
const input = sample();
let registryPath;

function cli(command, args, status = 0) {
  const result = spawnSync(process.execPath, ['dist/cli.js', command, ...args], { encoding: 'utf8' });
  assert.equal(result.status, status, result.stderr);
  return JSON.parse(status === 0 ? result.stdout : result.stderr);
}

function file(name, value) {
  const path = join(folder, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

function apply(name, expected, operation, clock, status = 0) {
  const path = file(name + '.json', { request: name, expected, operation, issuedAt: clock });
  return cli('apply', [...scope, path, registryPath, String(clock)], status);
}

try {
  // 1. 出片方与两家外包各自生成 Ed25519 密钥，独立可信渠道汇总成登记册。
  cli('keygen', ['issuer', 'studio-issuer', join(folder, 'issuer.json')]);
  cli('keygen', ['vendor', 'dialect-house', join(folder, 'dialect.json')]);
  cli('keygen', ['vendor', 'daily-dialogue', join(folder, 'daily.json')]);
  registryPath = cli('registry', [
    join(folder, 'issuer.json'), join(folder, 'dialect.json'), join(folder, 'daily.json'),
    join(folder, 'registry.json'),
  ]).registry;

  // 2. 导入含方言/专名例外问题的稿件（把阻断级术语降为复核级，模拟可例外放行的问题）。
  input.track.body = input.track.body.replace('waybell', 'silver bell');
  input.profile.terms = input.profile.terms.map(term => ({ ...term, level: 'review' }));
  const imported = apply('editor-import', null, { kind: 'replace', data: input }, 1_500);
  const work = cli('worklist', scope);
  const issue = work.items.find(item => item.issue.code === 'forbidden_term' && item.issue.scene === 'inn');
  assert.ok(issue);
  const cueText = issue.cueText.map(lines => lines.join('\n'))[0];

  // 3. 出片方离线签发委托：限定语种、场景与可处置的问题类型。
  const delegationBody = {
    delegation: 'dlg-river04-inn',
    issuer: 'studio-issuer',
    vendor: 'dialect-house',
    episode: 'river-04',
    scope: { locale: 'en', scenes: ['inn'], issueKinds: ['dialect', 'proper_name'] },
    issuedAt: 1_600,
  };
  cli('sign', ['delegation', join(folder, 'issuer.json'), file('delegation-body.json', delegationBody), join(folder, 'delegation.json')]);
  const delegation = JSON.parse(readFileSync(join(folder, 'delegation.json'), 'utf8'));
  apply('delegate-inn', imported.generation, { kind: 'delegate', envelope: delegation }, 1_650);

  // 4. 受托方在自己的离线机器上对确切文本与语境证据签名确认。
  const confirmationBody = {
    confirmation: 'cfm-waybell-1',
    delegation: 'dlg-river04-inn',
    vendor: 'dialect-house',
    revision: imported.revision,
    finding: issue.issue.id,
    cue: issue.issue.cues[0],
    cueText,
    scene: 'inn',
    issueKind: 'proper_name',
    evidence: { source: '银铃是客栈的暗号。', reference: '术语表例外清单 waybell' },
    outcome: 'waive',
    reason: '专名 waybell 为客栈暗号，保留既定方言译法',
    confirmedAt: 2_000,
  };
  cli('sign', ['confirmation', join(folder, 'dialect.json'), file('confirmation-body.json', confirmationBody), join(folder, 'confirmation.json')]);
  const confirmation = JSON.parse(readFileSync(join(folder, 'confirmation.json'), 'utf8'));
  const firstConfirm = apply('confirm-waybell', cli('status', scope).generation, { kind: 'confirm', envelope: confirmation }, 2_100);
  assert.equal(firstConfirm.replay, false);
  // 同一封确认重复传回：只记一次，不推进世代。
  const repeated = apply('confirm-waybell-repeat', cli('status', scope).generation, { kind: 'confirm', envelope: confirmation }, 2_100);
  assert.equal(repeated.replay, true);
  assert.equal(repeated.authority, firstConfirm.authority);

  // 5. 此时没有未决问题，固定在 4_000 签发交付包。
  const release = apply('release-v1', cli('status', scope).generation, { kind: 'deliver', format: 'vtt' }, 4_000);
  const delivered = cli('export', [...scope, release.delivery, exportsDir]);
  const received = cli('verify', [delivered.output, registryPath]);
  assert.equal(received.cues, 4);
  assert.equal(received.confirmations[0].eligible, true);
  assert.equal(received.confirmations[0].reason, 'eligible');
  assert.equal(received.manifest.issuedAt, 4_000);
  assert.deepEqual(received.signers.vendor, ['dialect-house']);

  // 6. 新稿到来：旧确认绑定的是旧 revision，自动失去用于新版本的资格（此时尚未撤销）。
  const nextInput = structuredClone(input);
  nextInput.track.body = nextInput.track.body.replace('The inn uses', 'The inn keeps');
  const newDraft = apply('new-draft', cli('status', scope).generation, { kind: 'replace', data: nextInput }, 4_500);
  assert.notEqual(newDraft.revision, imported.revision);
  const authority = cli('authority', scope);
  const stale = authority.confirmations.find(item => item.confirmation === 'cfm-waybell-1');
  assert.equal(stale.eligibleNow, false);
  assert.equal(stale.reason, 'revision_mismatch');
  apply('release-on-stale-receipt', newDraft.generation, { kind: 'deliver', format: 'vtt' }, 4_800, 1);

  // 7. 出片方事后撤销委托：影响未来签发，但旧包仍按其固定签发时间独立核验通过。
  const revocationBody = {
    revocation: 'rev-contract-end',
    delegation: 'dlg-river04-inn',
    issuer: 'studio-issuer',
    reason: '外包合同终止，撤回例外放行权限',
    revokedAt: 5_000,
  };
  cli('sign', ['revocation', join(folder, 'issuer.json'), file('revocation-body.json', revocationBody), join(folder, 'revocation.json')]);
  const revocation = JSON.parse(readFileSync(join(folder, 'revocation.json'), 'utf8'));
  apply('revoke-delegation', cli('status', scope).generation, { kind: 'revoke', envelope: revocation }, 5_000);
  const oldStillValid = cli('verify', [delivered.output, registryPath]);
  assert.equal(oldStillValid.confirmations[0].eligible, true);
  assert.equal(oldStillValid.manifest.delivery, release.delivery);
  apply('release-after-revoke', cli('status', scope).generation, { kind: 'deliver', format: 'srt' }, 6_000, 1);

  console.log(JSON.stringify({
    episode: received.manifest.episode,
    captions: received.cues,
    authorizedVendor: received.signers.vendor,
    fixedIssuedAt: received.manifest.issuedAt,
    oldPackageAfterRevoke: oldStillValid.confirmations[0].eligible,
    staleReceiptOnNewDraft: stale.reason,
  }, null, 2));
} finally {
  rmSync(folder, { recursive: true, force: true });
}
