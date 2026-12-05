import { constants, closeSync, fstatSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  canonical, DeskError, exactKeys, fields, fileSha, identifier, integer, language, list, sha,
} from '../episode/inputs.js';
import { evaluate, type AuthoritySnapshot, type AuthorityState } from '../delegation/authority.js';
import { KeyBook, readRegistry, type KeyRegistry } from '../delegation/keys.js';
import {
  verifyRecord,
  type AuthorityRecord,
  type ChallengeRecord,
  type ConfirmationRecord,
  type DelegationRecord,
  type RevocationRecord,
} from '../delegation/records.js';
import { parseSrt, type Cue } from '../episode/track.js';
import type { Finding } from '../language/findings.js';
import type { Revision } from '../review/inspection.js';
import type { Manifest } from './bundle.js';

const MAX_FILE_BYTES = 16 * 1024 * 1024;

function checkedRead(path: string, size?: number): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > MAX_FILE_BYTES || (size !== undefined && info.size !== size)) {
      throw new DeskError('release_size', '交付文件长度不符');
    }
    const encoded = readFileSync(fd);
    const text = new TextDecoder('utf-8', { fatal: true }).decode(encoded);
    if (Buffer.byteLength(text) !== encoded.length) {
      throw new DeskError('release_encoding', '交付文件必须使用无 BOM 的 UTF-8');
    }
    return text;
  } finally {
    closeSync(fd);
  }
}

function hash(value: unknown, name: string): string {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/u.test(value)) {
    throw new DeskError('release_hash', name + ' 缺少有效 SHA-256');
  }
  return value;
}

function parseJson(content: string, label: string): unknown {
  try {
    return JSON.parse(content) as unknown;
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new DeskError('release_json', label + ' 不是合法 JSON');
    }
    throw error;
  }
}

function readManifest(content: string): Manifest {
  const root = fields(parseJson(content, '发行清单'), '发行清单');
  exactKeys(root, ['schema', 'episode', 'locale', 'revision', 'delivery', 'issuedAt', 'files'], '发行清单');
  if (root.schema !== 2) {
    throw new DeskError('release_schema', '不支持此发行清单版本');
  }
  const data = fields(root.files, '发行文件');
  const names = Object.keys(data).sort();
  if (names.length !== 3 || !names.includes('inspection.json') || !names.includes('authorization.json')
      || !names.some(name => name === 'subtitles.vtt' || name === 'subtitles.srt')) {
    throw new DeskError('release_files', '发行清单须包含字幕、审核报告与授权快照');
  }
  const files: Manifest['files'] = {};
  for (const [name, value] of Object.entries(data)) {
    const meta = fields(value, name);
    exactKeys(meta, ['hash', 'bytes'], name);
    files[name] = {
      hash: hash(meta.hash, name),
      bytes: integer(meta.bytes, 1, MAX_FILE_BYTES, name),
    };
  }
  const manifest = {
    schema: 2 as const,
    episode: identifier(root.episode, '发行集号'),
    locale: language(root.locale, '发行语种'),
    revision: hash(root.revision, '审核版本'),
    delivery: hash(root.delivery, '交付版本'),
    issuedAt: integer(root.issuedAt, 0, 8_640_000_000_000, '固定签发时间'),
    files,
  };
  if (canonical(manifest) + '\n' !== content) {
    throw new DeskError('release_manifest', '发行清单并非交付时的标准编码');
  }
  return manifest;
}

function readSnapshot(content: string, manifest: Manifest): AuthoritySnapshot {
  const root = fields(parseJson(content, '授权快照'), '授权快照');
  exactKeys(root, ['schema', 'episode', 'locale', 'delegations', 'confirmations', 'revocations', 'challenges'], '授权快照');
  if (root.schema !== 1) {
    throw new DeskError('release_schema', '不支持此授权快照版本');
  }
  if (root.episode !== manifest.episode || root.locale !== manifest.locale) {
    throw new DeskError('release_authority', '授权快照的集号或语种与清单不符');
  }
  return root as unknown as AuthoritySnapshot;
}

export interface ConfirmationVerdict {
  confirmation: string;
  vendor: string;
  delegation: string;
  finding: string;
  eligible: boolean;
  reason: string;
}

export interface VerifiedBundle {
  manifest: Manifest;
  manifestHash: string;
  cues: number;
  findings: number;
  decisions: number;
  signers: { issuer: string[]; vendor: string[] };
  delegations: number;
  confirmations: ConfirmationVerdict[];
  revocations: number;
  challenges: number;
}

/**
 * 完全离线核验：登记册来自独立可信渠道。所有委托/确认/撤销/疑问的签名都在此核验，
 * 然后按清单里固定的签发时间点重放资格判断，而不是按核验当下的时间。
 */
export function verifyBundle(path: string, registryPath: string, expected?: string): VerifiedBundle {
  const registry: KeyRegistry = readRegistry(parseJson(checkedRead(registryPath), '密钥登记册'));
  const book = new KeyBook(registry);
  const root = resolve(path);
  if (!lstatSync(root).isDirectory() || root !== realpathSync(root)) {
    throw new DeskError('release_directory', '交付目录必须是普通目录');
  }
  const original = checkedRead(join(root, 'manifest.json'));
  const manifestHash = fileSha(original);
  if (expected !== undefined && manifestHash !== hash(expected, '发行清单')) {
    throw new DeskError('release_manifest_hash', '交付清单与另外收到的指纹不符');
  }
  const manifest = readManifest(original);
  const expectedNames = ['manifest.json', ...Object.keys(manifest.files)].sort();
  const diskNames = readdirSync(root).sort();
  if (canonical(expectedNames) !== canonical(diskNames)) {
    throw new DeskError('release_contents', '发行目录的实际文件集合与清单不一致');
  }
  const verified = new Map<string, string>();
  for (const [name, metadata] of Object.entries(manifest.files)) {
    const text = checkedRead(join(root, name), metadata.bytes);
    if (fileSha(text) !== metadata.hash) {
      throw new DeskError('release_file_hash', '文件指纹不符 ' + name);
    }
    verified.set(name, text);
  }
  const report = fields(parseJson(verified.get('inspection.json')!, '审核报告'), '审核报告');
  if (report.revision !== manifest.revision) {
    throw new DeskError('release_revision', '报告引用了其他审核版本');
  }
  const format = verified.has('subtitles.vtt') ? 'vtt' : 'srt';
  const subtitles = verified.get('subtitles.' + format)!;
  if (format === 'vtt' && !subtitles.startsWith('WEBVTT\n\n')) {
    throw new DeskError('release_vtt', 'WebVTT 缺少文本头');
  }
  const cues = parseSrt(format === 'vtt' ? subtitles.slice(8) : subtitles, 0);
  const decisions = list(report.decisions, '发行审核决定', 4000);
  const request = identifier(report.request, '发行请求');
  const snapshot = readSnapshot(verified.get('authorization.json')!, manifest);
  const derivedId = sha({
    revision: manifest.revision,
    format,
    decisions,
    request,
    issuedAt: manifest.issuedAt,
    authority: snapshot,
  });
  if (derivedId !== manifest.delivery) {
    throw new DeskError('release_identity', '报告、授权快照与交付标识不符');
  }
  const inspection = report;
  const stats = fields(inspection.stats, '诊断汇总');
  if (cues.length !== stats.cues) {
    throw new DeskError('release_cues', '审核报告的字幕数量与交付文件不符');
  }
  const authority = verifyAuthority(snapshot, book);
  const findings = list(inspection.findings, '诊断条目', 200000) as Finding[];
  const revisionView: Revision = {
    id: manifest.revision,
    prior: null,
    input: {
      script: { episode: manifest.episode, locale: '', utterances: [] },
      track: { locale: manifest.locale, timeOffset: 0, cues: cues as Cue[] },
      profile: { locale: manifest.locale } as Revision['input']['profile'],
      anchors: [],
    },
    inspection: { alignment: [], findings, stats: inspection.stats as Revision['inspection']['stats'] },
  };
  const verdicts: ConfirmationVerdict[] = snapshot.confirmations.map(envelope => {
    const record = authority.confirmations.find(item => item.confirmation === envelope.confirmation)!;
    const eligibility = evaluate(authority, record, revisionView, manifest.issuedAt);
    return {
      confirmation: record.confirmation,
      vendor: record.vendor,
      delegation: record.delegation,
      finding: record.finding,
      eligible: eligibility.eligible,
      reason: eligibility.reason,
    };
  });
  const waivedInternal = new Set(
    decisions
      .filter((item): item is { outcome: 'waive'; finding: string } =>
        typeof item === 'object' && item !== null
        && (item as { outcome?: unknown }).outcome === 'waive'
        && typeof (item as { finding?: unknown }).finding === 'string')
      .map(item => item.finding),
  );
  const eligibleByFinding = new Map<string, ConfirmationRecord>();
  for (const verdict of verdicts) {
    if (verdict.eligible) {
      const record = authority.confirmations.find(item => item.confirmation === verdict.confirmation)!;
      if (record.outcome === 'waive') {
        eligibleByFinding.set(record.finding, record);
      }
    }
  }
  for (const finding of findings) {
    if (finding.severity === 'block') {
      throw new DeskError('release_unresolved', '交付字幕仍含硬性阻断问题 ' + finding.id);
    }
    if (!waivedInternal.has(finding.id) && !eligibleByFinding.has(finding.id)) {
      throw new DeskError('release_unresolved', '问题缺少仍然有效的放行决定 ' + finding.id);
    }
  }
  const issuers = new Set<string>();
  const vendors = new Set<string>();
  for (const record of [...snapshot.delegations, ...snapshot.revocations]) {
    issuers.add(record.issuer);
  }
  for (const record of [...snapshot.confirmations, ...snapshot.challenges]) {
    vendors.add(record.vendor);
  }
  return {
    manifest,
    manifestHash,
    cues: cues.length,
    findings: findings.length,
    decisions: decisions.length,
    signers: { issuer: [...issuers].sort(), vendor: [...vendors].sort() },
    delegations: snapshot.delegations.length,
    confirmations: verdicts,
    revocations: snapshot.revocations.length,
    challenges: snapshot.challenges.length,
  };
}

/** 逐条验签并检查内部引用一致性，重建可用于资格评估的授权状态。 */
function verifyAuthority(snapshot: AuthoritySnapshot, book: KeyBook): AuthorityState {
  const records: AuthorityRecord[] = [
    ...snapshot.delegations,
    ...snapshot.confirmations,
    ...snapshot.revocations,
    ...snapshot.challenges,
  ];
  const state: AuthorityState = {
    schema: 1,
    episode: snapshot.episode,
    locale: snapshot.locale,
    delegations: [],
    confirmations: [],
    revocations: [],
    challenges: [],
  };
  const seen = new Set<string>();
  for (const envelope of records) {
    const record = verifyRecord(book, envelope);
    if (seen.has(record.id)) {
      throw new DeskError('release_authority', '授权快照含重复记录');
    }
    seen.add(record.id);
    if ('scope' in record) {
      const delegation = record as DelegationRecord;
      if (delegation.episode !== snapshot.episode || delegation.scope.locale !== snapshot.locale) {
        throw new DeskError('release_authority', '委托范围与交付的集号或语种不符');
      }
      state.delegations.push(delegation);
    } else if ('outcome' in record) {
      state.confirmations.push(record as ConfirmationRecord);
    } else if ('revokedAt' in record) {
      state.revocations.push(record as RevocationRecord);
    } else {
      state.challenges.push(record as ChallengeRecord);
    }
  }
  const delegationIds = new Set(state.delegations.map(item => item.delegation));
  const vendorByDelegation = new Map(state.delegations.map(item => [item.delegation, item.vendor]));
  const issuerByDelegation = new Map(state.delegations.map(item => [item.delegation, item.issuer]));
  for (const confirmation of state.confirmations) {
    if (!delegationIds.has(confirmation.delegation)
        || vendorByDelegation.get(confirmation.delegation) !== confirmation.vendor) {
      throw new DeskError('release_authority', '确认引用了不存在或受托方不符的委托');
    }
  }
  for (const challenge of state.challenges) {
    if (!delegationIds.has(challenge.delegation)
        || vendorByDelegation.get(challenge.delegation) !== challenge.vendor) {
      throw new DeskError('release_authority', '范围疑问引用了不存在或受托方不符的委托');
    }
  }
  for (const revocation of state.revocations) {
    if (!delegationIds.has(revocation.delegation)
        || issuerByDelegation.get(revocation.delegation) !== revocation.issuer) {
      throw new DeskError('release_authority', '撤销通知引用了不存在或签发方不符的委托');
    }
  }
  return state;
}
