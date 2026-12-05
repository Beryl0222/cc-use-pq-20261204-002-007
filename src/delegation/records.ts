import {
  choice, DeskError, exactKeys, fields, identifier, integer, language, list, sha, text, unique,
} from '../episode/inputs.js';
import type { FindingCode } from '../language/findings.js';
import {
  KeyBook, signDetached, verifyDetached,
} from './keys.js';

export type IssueKind = 'dialect' | 'proper_name';
export const ISSUE_KINDS = ['dialect', 'proper_name'] as const;

/** 委托范围：目标语种、场景集合、可处置的语言问题类型。空场景集表示全部场景。 */
export interface Scope {
  locale: string;
  scenes: string[];
  issueKinds: IssueKind[];
}

export interface DelegationEnvelope {
  delegation: string;
  issuer: string;
  vendor: string;
  episode: string;
  scope: Scope;
  issuedAt: number;
  signature: string;
}

export interface DelegationRecord extends DelegationEnvelope {
  id: string;
}

export interface ConfirmationEnvelope {
  confirmation: string;
  delegation: string;
  vendor: string;
  revision: string;
  finding: string;
  cue: string;
  cueText: string;
  scene: string | null;
  issueKind: IssueKind;
  evidence: Record<string, string>;
  outcome: 'waive' | 'reopen';
  reason: string;
  confirmedAt: number;
  signature: string;
}

export interface ConfirmationRecord extends ConfirmationEnvelope {
  id: string;
}

export interface RevocationEnvelope {
  revocation: string;
  delegation: string;
  issuer: string;
  reason: string;
  revokedAt: number;
  signature: string;
}

export interface RevocationRecord extends RevocationEnvelope {
  id: string;
}

export interface ChallengeEnvelope {
  challenge: string;
  delegation: string;
  vendor: string;
  revision: string;
  scene: string | null;
  issueKind: IssueKind | null;
  reason: string;
  challengedAt: number;
  signature: string;
}

export interface ChallengeRecord extends ChallengeEnvelope {
  id: string;
}

export type AuthorityRecord =
  | DelegationRecord | ConfirmationRecord | RevocationRecord | ChallengeRecord;

function millis(value: unknown, path: string): number {
  return integer(value, 0, 8_640_000_000_000, path);
}

function readScope(value: unknown, path: string): Scope {
  const row = fields(value, path);
  exactKeys(row, ['locale', 'scenes', 'issueKinds'], path);
  const scenes = list(row.scenes, path + ' 场景', 100).map(item => identifier(item, path + ' 场景'));
  unique(scenes, item => item, path + ' 场景');
  const issueKinds = list(row.issueKinds, path + ' 问题类型', ISSUE_KINDS.length, 1)
    .map(item => choice<IssueKind>(item, ISSUE_KINDS, path + ' 问题类型'));
  unique(issueKinds, item => item, path + ' 问题类型');
  return { locale: language(row.locale, path + ' 语种'), scenes, issueKinds };
}

function readEvidence(value: unknown, path: string): Record<string, string> {
  const row = fields(value, path);
  const entries = Object.entries(row);
  list(entries, path + ' 语境证据', 20, 1);
  const evidence: Record<string, string> = {};
  for (const [key, item] of entries) {
    identifier(key, path + ' 证据名称');
    evidence[key] = text(item, path + ' 证据 ' + key, 600);
  }
  return evidence;
}

/** 去掉签名后的待签内容，所有记录都对这份规范化内容签名。 */
function unsigned<T extends { signature: string }>(envelope: T): Omit<T, 'signature'> {
  const { signature: _signature, ...body } = envelope;
  return body;
}

function signedId(envelope: { signature: string }): string {
  return sha(unsigned(envelope));
}

export function readDelegationEnvelope(value: unknown): DelegationEnvelope {
  const row = fields(value, '委托');
  exactKeys(row, ['delegation', 'issuer', 'vendor', 'episode', 'scope', 'issuedAt', 'signature', 'id'], '委托');
  return {
    delegation: identifier(row.delegation, '委托标识'),
    issuer: identifier(row.issuer, '签发方'),
    vendor: identifier(row.vendor, '受托方'),
    episode: identifier(row.episode, '集号'),
    scope: readScope(row.scope, '委托范围'),
    issuedAt: millis(row.issuedAt, '签发时间'),
    signature: text(row.signature, '委托签名', 512),
  };
}

export function readConfirmationEnvelope(value: unknown): ConfirmationEnvelope {
  const row = fields(value, '确认');
  exactKeys(row, [
    'confirmation', 'delegation', 'vendor', 'revision', 'finding', 'cue', 'cueText', 'scene',
    'issueKind', 'evidence', 'outcome', 'reason', 'confirmedAt', 'signature', 'id',
  ], '确认');
  return {
    confirmation: identifier(row.confirmation, '确认标识'),
    delegation: identifier(row.delegation, '委托标识'),
    vendor: identifier(row.vendor, '受托方'),
    revision: sha64(row.revision, '审核版本'),
    finding: sha64(row.finding, '问题标识'),
    cue: identifier(row.cue, '字幕编号'),
    cueText: text(row.cueText, '确切字幕文本', 900),
    scene: row.scene === null ? null : identifier(row.scene, '场景'),
    issueKind: choice<IssueKind>(row.issueKind, ISSUE_KINDS, '问题类型'),
    evidence: readEvidence(row.evidence, '语境证据'),
    outcome: choice(row.outcome, ['waive', 'reopen'] as const, '确认结论'),
    reason: text(row.reason, '确认理由', 400),
    confirmedAt: millis(row.confirmedAt, '确认时间'),
    signature: text(row.signature, '确认签名', 512),
  };
}

export function readRevocationEnvelope(value: unknown): RevocationEnvelope {
  const row = fields(value, '撤销通知');
  exactKeys(row, ['revocation', 'delegation', 'issuer', 'reason', 'revokedAt', 'signature', 'id'], '撤销通知');
  return {
    revocation: identifier(row.revocation, '撤销标识'),
    delegation: identifier(row.delegation, '委托标识'),
    issuer: identifier(row.issuer, '签发方'),
    reason: text(row.reason, '撤销理由', 400),
    revokedAt: millis(row.revokedAt, '撤销时间'),
    signature: text(row.signature, '撤销签名', 512),
  };
}

export function readChallengeEnvelope(value: unknown): ChallengeEnvelope {
  const row = fields(value, '范围疑问');
  exactKeys(row, [
    'challenge', 'delegation', 'vendor', 'revision', 'scene', 'issueKind', 'reason', 'challengedAt', 'signature', 'id',
  ], '范围疑问');
  return {
    challenge: identifier(row.challenge, '疑问标识'),
    delegation: identifier(row.delegation, '委托标识'),
    vendor: identifier(row.vendor, '受托方'),
    revision: sha64(row.revision, '审核版本'),
    scene: row.scene === null ? null : identifier(row.scene, '场景'),
    issueKind: row.issueKind === null ? null : choice<IssueKind>(row.issueKind, ISSUE_KINDS, '问题类型'),
    reason: text(row.reason, '疑问理由', 400),
    challengedAt: millis(row.challengedAt, '疑问时间'),
    signature: text(row.signature, '疑问签名', 512),
  };
}

function sha64(value: unknown, path: string): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/u.test(value)) {
    throw new DeskError('invalid_fingerprint', path + ' 需要完整的 SHA-256');
  }
  return value;
}

export function signDelegation(privateKeyHex: string, body: Omit<DelegationEnvelope, 'signature'>): DelegationRecord {
  const envelope = { ...body, signature: signDetached(privateKeyHex, body) };
  return { ...envelope, id: signedId(envelope) };
}

export function signConfirmation(privateKeyHex: string, body: Omit<ConfirmationEnvelope, 'signature'>): ConfirmationRecord {
  const envelope = { ...body, signature: signDetached(privateKeyHex, body) };
  return { ...envelope, id: signedId(envelope) };
}

export function signRevocation(privateKeyHex: string, body: Omit<RevocationEnvelope, 'signature'>): RevocationRecord {
  const envelope = { ...body, signature: signDetached(privateKeyHex, body) };
  return { ...envelope, id: signedId(envelope) };
}

export function signChallenge(privateKeyHex: string, body: Omit<ChallengeEnvelope, 'signature'>): ChallengeRecord {
  const envelope = { ...body, signature: signDetached(privateKeyHex, body) };
  return { ...envelope, id: signedId(envelope) };
}

/** 用密钥登记册独立核验一条记录的签名与签署角色，并返回带内容指纹的记录。 */
export function verifyRecord(book: KeyBook, value: unknown): AuthorityRecord {
  const row = fields(value, '授权记录');
  if (!('signature' in row) || typeof row.signature !== 'string') {
    throw new DeskError('invalid_signature', '授权记录缺少签名');
  }
  if (typeof row.confirmation === 'string') {
    const envelope = readConfirmationEnvelope(value);
    verifyDetached(book, envelope.vendor, 'vendor', unsigned(envelope), envelope.signature);
    return { ...envelope, id: signedId(envelope) };
  }
  if (typeof row.challenge === 'string') {
    const envelope = readChallengeEnvelope(value);
    verifyDetached(book, envelope.vendor, 'vendor', unsigned(envelope), envelope.signature);
    return { ...envelope, id: signedId(envelope) };
  }
  if (typeof row.revocation === 'string') {
    const envelope = readRevocationEnvelope(value);
    verifyDetached(book, envelope.issuer, 'issuer', unsigned(envelope), envelope.signature);
    return { ...envelope, id: signedId(envelope) };
  }
  const envelope = readDelegationEnvelope(value);
  verifyDetached(book, envelope.issuer, 'issuer', unsigned(envelope), envelope.signature);
  return { ...envelope, id: signedId(envelope) };
}

export function issueKindsFor(code: FindingCode): IssueKind[] {
  if (code === 'missing_term' || code === 'forbidden_term') {
    return ['dialect', 'proper_name'];
  }
  return [];
}
