import { DeskError } from '../episode/inputs.js';
import type { FindingCode } from '../language/findings.js';
import type { Revision } from '../review/inspection.js';
import { KeyBook } from './keys.js';
import {
  issueKindsFor,
  verifyRecord,
  type ChallengeRecord,
  type ConfirmationRecord,
  type DelegationRecord,
  type RevocationRecord,
} from './records.js';

export interface AuthorityState {
  schema: 1;
  episode: string;
  locale: string;
  delegations: DelegationRecord[];
  confirmations: ConfirmationRecord[];
  revocations: RevocationRecord[];
  challenges: ChallengeRecord[];
}

export function emptyAuthority(episode: string, locale: string): AuthorityState {
  return { schema: 1, episode, locale, delegations: [], confirmations: [], revocations: [], challenges: [] };
}

const CAPS = {
  delegations: 200,
  confirmations: 4000,
  revocations: 400,
  challenges: 1000,
} as const;

export type EligibilityReason =
  | 'eligible'
  | 'delegation_missing'
  | 'delegation_locale'
  | 'delegation_scene'
  | 'delegation_issue_kind'
  | 'delegation_revoked'
  | 'delegation_not_yet_effective'
  | 'delegation_revoked_before_confirmation'
  | 'scope_challenged'
  | 'revision_mismatch'
  | 'finding_mismatch'
  | 'cue_mismatch'
  | 'scene_mismatch'
  | 'issue_kind_not_applicable'
  | 'cue_text_mismatch';

export interface Eligibility {
  eligible: boolean;
  reason: EligibilityReason;
  delegation: DelegationRecord | null;
  revocation: RevocationRecord | null;
  challenge: ChallengeRecord | null;
}

function latestRevocation(state: AuthorityState, delegationId: string): RevocationRecord | null {
  return state.revocations
    .filter(item => item.delegation === delegationId)
    .sort((a, b) => a.revokedAt - b.revokedAt || a.id.localeCompare(b.id, 'en'))
    .at(-1) ?? null;
}

function findChallenge(
  state: AuthorityState,
  confirmation: ConfirmationRecord,
): ChallengeRecord | null {
  return state.challenges.find(item =>
    item.delegation === confirmation.delegation
    && item.vendor === confirmation.vendor
    && item.revision === confirmation.revision
    && (item.scene === null || item.scene === confirmation.scene)
    && (item.issueKind === null || item.issueKind === confirmation.issueKind)
    && item.challengedAt >= confirmation.confirmedAt) ?? null;
}

function findDelegation(state: AuthorityState, id: string): DelegationRecord | undefined {
  return state.delegations.find(item => item.delegation === id);
}

/** 与具体审核版本无关的结构性资格检查；时间点由调用方通过 nowMillis 控制。 */
export function evaluate(
  state: AuthorityState,
  confirmation: ConfirmationRecord,
  revision: Revision,
  nowMillis: number,
): Eligibility {
  const none: Omit<Eligibility, 'reason'> = { eligible: false, delegation: null, revocation: null, challenge: null };
  const fail = (reason: EligibilityReason, extra: Partial<Eligibility> = {}): Eligibility => ({ ...none, ...extra, reason });
  const delegation = findDelegation(state, confirmation.delegation) ?? null;
  if (!delegation) {
    return fail('delegation_missing');
  }
  const revocation = latestRevocation(state, confirmation.delegation);
  if (delegation.scope.locale !== state.locale) {
    return fail('delegation_locale', { delegation });
  }
  if (delegation.episode !== state.episode) {
    return fail('delegation_missing', { delegation });
  }
  if (delegation.scope.scenes.length && (confirmation.scene === null || !delegation.scope.scenes.includes(confirmation.scene))) {
    return fail('delegation_scene', { delegation });
  }
  if (!delegation.scope.issueKinds.includes(confirmation.issueKind)) {
    return fail('delegation_issue_kind', { delegation });
  }
  if (nowMillis < delegation.issuedAt) {
    return fail('delegation_not_yet_effective', { delegation });
  }
  if (revocation) {
    if (revocation.revokedAt <= confirmation.confirmedAt) {
      return fail('delegation_revoked_before_confirmation', { delegation, revocation });
    }
    if (nowMillis >= revocation.revokedAt) {
      return fail('delegation_revoked', { delegation, revocation });
    }
  }
  const challenge = findChallenge(state, confirmation);
  if (challenge) {
    return fail('scope_challenged', { delegation, revocation, challenge });
  }
  if (confirmation.revision !== revision.id) {
    return fail('revision_mismatch', { delegation, revocation });
  }
  const finding = revision.inspection.findings.find(item => item.id === confirmation.finding);
  if (!finding) {
    return fail('finding_mismatch', { delegation, revocation });
  }
  if (!finding.cues.includes(confirmation.cue)) {
    return fail('cue_mismatch', { delegation, revocation });
  }
  if (finding.scene !== confirmation.scene) {
    return fail('scene_mismatch', { delegation, revocation });
  }
  if (!issueKindsFor(finding.code as FindingCode).includes(confirmation.issueKind)) {
    return fail('issue_kind_not_applicable', { delegation, revocation });
  }
  const cue = revision.input.track.cues.find(item => item.id === confirmation.cue);
  if (!cue || cue.lines.join('\n') !== confirmation.cueText) {
    return fail('cue_text_mismatch', { delegation, revocation });
  }
  return { eligible: true, reason: 'eligible', delegation, revocation, challenge: null };
}

export interface ConfirmationExplanation {
  confirmation: ConfirmationRecord;
  eligibility: Eligibility;
}

/** 当前版本下，受托方对单个问题仍可用于发行的确认（仅 waive 结论能放行）。 */
export function eligibleConfirmations(
  state: AuthorityState,
  revision: Revision,
  nowMillis: number,
): ConfirmationExplanation[] {
  return state.confirmations.map(confirmation => ({
    confirmation,
    eligibility: evaluate(state, confirmation, revision, nowMillis),
  }));
}

export function confirmationFor(
  state: AuthorityState,
  findingId: string,
  revision: Revision,
  nowMillis: number,
): ConfirmationExplanation | null {
  const match = eligibleConfirmations(state, revision, nowMillis)
    .filter(item => item.eligibility.eligible
      && item.confirmation.finding === findingId
      && item.confirmation.outcome === 'waive')
    .sort((a, b) => b.confirmation.confirmedAt - a.confirmation.confirmedAt
      || a.confirmation.id.localeCompare(b.confirmation.id, 'en'))
    .at(0);
  return match ?? null;
}

export interface IngestResult {
  state: AuthorityState;
  replay: boolean;
  record: DelegationRecord | ConfirmationRecord | RevocationRecord | ChallengeRecord;
}

function uniqueIds(rows: { id: string }[], label: string): void {
  const seen = new Set<string>();
  for (const row of rows) {
    if (seen.has(row.id)) {
      throw new DeskError('duplicate_authority', label + ' 出现重复内容指纹 ' + row.id);
    }
    seen.add(row.id);
  }
}

function assertBusinessIdFree(
  state: AuthorityState,
  kind: 'delegations' | 'confirmations' | 'revocations' | 'challenges',
  businessId: string,
  field: string,
): void {
  const rows = state[kind] as unknown as readonly Record<string, unknown>[];
  if (rows.some(row => row[field] === businessId)) {
    throw new DeskError('reused_authority_id', field + ' 已经对应另一份记录');
  }
}

/** 核验签名后把记录写入授权状态；同一记录重复传入只记一次（幂等）。 */
export function ingest(
  previous: AuthorityState,
  book: KeyBook,
  envelope: unknown,
): IngestResult {
  const record = verifyRecord(book, envelope);
  const state = structuredClone(previous);
  switch (true) {
    case 'delegation' in record && !('revocation' in record) && !('confirmation' in record) && !('challenge' in record): {
      const row = record as DelegationRecord;
      const existing = state.delegations.find(item => item.id === row.id);
      if (existing) {
        return { state, replay: true, record: existing };
      }
      assertBusinessIdFree(state, 'delegations', row.delegation, 'delegation');
      if (state.delegations.length >= CAPS.delegations) {
        throw new DeskError('authority_capacity', '委托数量已达上限');
      }
      if (row.episode !== state.episode || row.scope.locale !== state.locale) {
        throw new DeskError('authority_mismatch', '委托的集号或语种与当前工作区不一致');
      }
      state.delegations.push(row);
      return { state, replay: false, record: row };
    }
    case 'confirmation' in record: {
      const row = record as ConfirmationRecord;
      const existing = state.confirmations.find(item => item.id === row.id);
      if (existing) {
        return { state, replay: true, record: existing };
      }
      assertBusinessIdFree(state, 'confirmations', row.confirmation, 'confirmation');
      if (state.confirmations.length >= CAPS.confirmations) {
        throw new DeskError('authority_capacity', '确认回执数量已达上限');
      }
      const delegation = findDelegation(state, row.delegation);
      if (!delegation) {
        throw new DeskError('delegation_missing', '确认引用的委托尚未入册');
      }
      if (delegation.vendor !== row.vendor) {
        throw new DeskError('signer_role', '确认方不是该委托指定的受托方');
      }
      if (row.confirmedAt < delegation.issuedAt) {
        throw new DeskError('confirmation_before_delegation', '确认时间早于委托签发时间');
      }
      const revocation = latestRevocation(state, row.delegation);
      if (revocation && revocation.revokedAt <= row.confirmedAt) {
        throw new DeskError('delegation_revoked', '委托在该确认之前已被撤销');
      }
      state.confirmations.push(row);
      return { state, replay: false, record: row };
    }
    case 'revocation' in record: {
      const row = record as RevocationRecord;
      const existing = state.revocations.find(item => item.id === row.id);
      if (existing) {
        return { state, replay: true, record: existing };
      }
      assertBusinessIdFree(state, 'revocations', row.revocation, 'revocation');
      if (state.revocations.length >= CAPS.revocations) {
        throw new DeskError('authority_capacity', '撤销通知数量已达上限');
      }
      const delegation = findDelegation(state, row.delegation);
      if (!delegation) {
        throw new DeskError('delegation_missing', '撤销通知引用的委托尚未入册');
      }
      if (delegation.issuer !== row.issuer) {
        throw new DeskError('signer_role', '撤销方不是该委托的原始签发方');
      }
      state.revocations.push(row);
      return { state, replay: false, record: row };
    }
    default: {
      const row = record as ChallengeRecord;
      const existing = state.challenges.find(item => item.id === row.id);
      if (existing) {
        return { state, replay: true, record: existing };
      }
      assertBusinessIdFree(state, 'challenges', row.challenge, 'challenge');
      if (state.challenges.length >= CAPS.challenges) {
        throw new DeskError('authority_capacity', '范围疑问数量已达上限');
      }
      const delegation = findDelegation(state, row.delegation);
      if (!delegation) {
        throw new DeskError('delegation_missing', '范围疑问引用的委托尚未入册');
      }
      if (delegation.vendor !== row.vendor) {
        throw new DeskError('signer_role', '疑问方不是该委托指定的受托方');
      }
      state.challenges.push(row);
      return { state, replay: false, record: row };
    }
  }
}

export function checkIntegrity(state: AuthorityState): void {
  uniqueIds(state.delegations, '委托');
  uniqueIds(state.confirmations, '确认回执');
  uniqueIds(state.revocations, '撤销通知');
  uniqueIds(state.challenges, '范围疑问');
}

/** 供交付包内嵌的授权快照；核验端无需联网即可重放全部资格判断。 */
export interface AuthoritySnapshot {
  schema: 1;
  episode: string;
  locale: string;
  delegations: DelegationRecord[];
  confirmations: ConfirmationRecord[];
  revocations: RevocationRecord[];
  challenges: ChallengeRecord[];
}

export function snapshot(state: AuthorityState): AuthoritySnapshot {
  return {
    schema: 1,
    episode: state.episode,
    locale: state.locale,
    delegations: state.delegations,
    confirmations: state.confirmations,
    revocations: state.revocations,
    challenges: state.challenges,
  };
}
