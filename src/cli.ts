import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { bundle, materialize } from './delivery/bundle.js';
import { verifyBundle } from './delivery/verify.js';
import {
  DeskError, choice, identifier, integer,
} from './episode/inputs.js';
import { WrapAdvisor } from './language/wrap.js';
import {
  eligibleConfirmations,
} from './delegation/authority.js';
import {
  generateKeyPair, readKeyPairFile, readRegistry, registryFromPairs,
} from './delegation/keys.js';
import {
  signChallenge, signConfirmation, signDelegation, signRevocation,
} from './delegation/records.js';
import { compare } from './review/compare.js';
import { parseInput, revision } from './review/inspection.js';
import { current, readRequest, unresolved } from './review/state.js';
import { timeline } from './review/timeline.js';
import { readFilters, worklist } from './review/worklist.js';
import { Journal } from './storage/journal.js';

const help = [
  '用法',
  '  node dist/cli.js inspect INPUT.json',
  '  node dist/cli.js keygen ROLE NAME OUTPUT.json        （ROLE 为 issuer 或 vendor）',
  '  node dist/cli.js registry KEY1.json KEY2.json OUTPUT.json',
  '  node dist/cli.js sign KIND KEY.json BODY.json OUTPUT.json  （KIND 为 delegation、confirmation、revocation 或 challenge）',
  '  node dist/cli.js apply ROOT EPISODE LOCALE REQUEST.json [REGISTRY.json] [CLOCK_MILLIS]',
  '  node dist/cli.js status ROOT EPISODE LOCALE',
  '  node dist/cli.js authority ROOT EPISODE LOCALE',
  '  node dist/cli.js worklist ROOT EPISODE LOCALE [FILTER.json]',
  '  node dist/cli.js timeline ROOT EPISODE LOCALE [SCENE]',
  '  node dist/cli.js compare ROOT EPISODE LOCALE FROM TO',
  '  node dist/cli.js suggest ROOT EPISODE LOCALE CUE',
  '  node dist/cli.js export ROOT EPISODE LOCALE DELIVERY OUTPUT',
  '  node dist/cli.js verify OUTPUT REGISTRY.json [MANIFEST_SHA256]',
].join('\n');

function jsonInput(path: string): unknown {
  const meta = lstatSync(path);
  if (!meta.isFile() || meta.size > 8 * 1024 * 1024) {
    throw new DeskError('input_file', '只接受 8 MiB 以内的普通 JSON 文件');
  }
  try {
    return JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/u, '')) as unknown;
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new DeskError('input_json', '输入 JSON 无法解析');
    }
    throw error;
  }
}

const arity = {
  apply: [4, 5, 6],
  status: [3],
  authority: [3],
  worklist: [3, 4],
  timeline: [3, 4],
  compare: [5],
  suggest: [4],
  export: [5],
} as const;

function writeJson(path: string, value: unknown): void {
  writeFileSync(path, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
}

function execute(argv: string[]): unknown {
  const [verb, ...args] = argv;
  if (verb === 'inspect') {
    if (args.length !== 1) {
      throw new DeskError('usage', help);
    }
    const version = revision(parseInput(jsonInput(args[0]!)), null);
    return { revision: version.id, ...version.inspection };
  }
  if (verb === 'keygen') {
    if (args.length !== 3) {
      throw new DeskError('usage', help);
    }
    const role = choice(args[0], ['issuer', 'vendor'], '密钥角色');
    const file = generateKeyPair(role, identifier(args[1], '名称'));
    writeJson(args[2]!, file);
    return { role: file.role, name: file.name, publicKey: file.publicKey, keyFile: args[2] };
  }
  if (verb === 'registry') {
    if (args.length < 3) {
      throw new DeskError('usage', help);
    }
    const output = args[args.length - 1]!;
    const pairs = args.slice(0, -1).map(path => readKeyPairFile(jsonInput(path)));
    const registry = registryFromPairs(pairs);
    readRegistry(registry);
    writeJson(output, registry);
    return { registry: output, keys: registry.keys.map(entry => ({ role: entry.role, name: entry.name })) };
  }
  if (verb === 'sign') {
    if (args.length !== 4) {
      throw new DeskError('usage', help);
    }
    const kind = choice(args[0], ['delegation', 'confirmation', 'revocation', 'challenge'], '签名类型');
    const keyFile = readKeyPairFile(jsonInput(args[1]!));
    const body = jsonInput(args[2]!);
    const signers = {
      delegation: signDelegation,
      confirmation: signConfirmation,
      revocation: signRevocation,
      challenge: signChallenge,
    } as const;
    const record = signers[kind](keyFile.privateKey, body as never);
    writeJson(args[3]!, record);
    return { kind, id: record.id, output: args[3] };
  }
  if (verb === 'verify' && (args.length === 2 || args.length === 3)) {
    return verifyBundle(args[0]!, args[1]!, args[2]);
  }
  if (!verb || !Object.hasOwn(arity, verb)) {
    throw new DeskError('usage', help);
  }
  const action = choice(
    verb,
    ['apply', 'status', 'authority', 'worklist', 'timeline', 'compare', 'suggest', 'export'],
    '操作',
  );
  if (!(arity[action] as readonly number[]).includes(args.length)) {
    throw new DeskError('usage', help);
  }
  const [path, episode, locale, first, second, third] = args;
  const registry = action === 'apply' && args.length >= 5 && args[4]
    ? readRegistry(jsonInput(args[4]))
    : undefined;
  const clock = action === 'apply' && args.length === 6
    ? integer(Number(args[5]), 0, 8_640_000_000_000, '时钟时间')
    : Date.now();
  const journal = new Journal(path!, episode!, locale!, action === 'apply', registry);
  if (action === 'apply') {
    const request = readRequest(jsonInput(first!));
    const result = journal.commit(request, clock);
    return { ...result.receipt, replay: result.replay };
  }
  const state = journal.load();
  if (action === 'authority') {
    const version = state.revisions.at(-1) ?? null;
    const explanations = version
      ? eligibleConfirmations(state.authority, version, Date.now())
      : state.authority.confirmations.map(confirmation => ({
        confirmation,
        eligibility: { eligible: false, reason: 'empty_desk' as const },
      }));
    return {
      episode: state.episode,
      locale: state.locale,
      delegations: state.authority.delegations.map(item => ({
        delegation: item.delegation,
        issuer: item.issuer,
        vendor: item.vendor,
        scope: item.scope,
        issuedAt: item.issuedAt,
      })),
      revocations: state.authority.revocations.map(item => ({
        revocation: item.revocation,
        delegation: item.delegation,
        revokedAt: item.revokedAt,
      })),
      challenges: state.authority.challenges.map(item => ({
        challenge: item.challenge,
        delegation: item.delegation,
        revision: item.revision,
        scene: item.scene,
        issueKind: item.issueKind,
        challengedAt: item.challengedAt,
      })),
      confirmations: explanations.map(({ confirmation, eligibility }) => ({
        confirmation: confirmation.confirmation,
        delegation: confirmation.delegation,
        vendor: confirmation.vendor,
        revision: confirmation.revision,
        finding: confirmation.finding,
        cue: confirmation.cue,
        issueKind: confirmation.issueKind,
        confirmedAt: confirmation.confirmedAt,
        eligibleNow: eligibility.eligible,
        reason: eligibility.reason,
      })),
    };
  }
  if (action === 'timeline') {
    return timeline(state, first);
  }
  if (action === 'worklist') {
    return worklist(state, readFilters(first ? jsonInput(first) : {}), Date.now());
  }
  if (action === 'export') {
    const value = bundle(state, first!);
    return { output: materialize(second!, value), manifest: value.manifest };
  }
  if (action === 'compare') {
    return compare(state, first!, second!);
  }
  const version = current(state);
  if (action === 'suggest') {
    const id = identifier(first, '字幕编号');
    const cue = version.input.track.cues.find(item => item.id === id);
    if (!cue) {
      throw new DeskError('cue_missing', '当前审核版本中找不到该字幕');
    }
    return new WrapAdvisor(version.input.profile).suggest(cue);
  }
  return {
    episode: state.episode,
    locale: state.locale,
    generation: state.generation,
    revision: version.id,
    stats: version.inspection.stats,
    unresolved: unresolved(state, Date.now()),
    revisions: state.revisions.map(item => ({ id: item.id, prior: item.prior })),
    deliveries: state.deliveries.map(item => ({
      id: item.id,
      revision: item.revision,
      format: item.format,
      issuedAt: item.issuedAt,
    })),
  };
}

try {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write(help + '\n');
  } else {
    process.stdout.write(JSON.stringify(execute(args), null, 2) + '\n');
  }
} catch (error) {
  const response = error instanceof DeskError
    ? { error: error.code, message: error.message }
    : { error: 'io', message: error instanceof Error ? error.message : String(error) };
  process.stderr.write(JSON.stringify(response) + '\n');
  process.exitCode = response.error === 'usage' ? 2 : 1;
}
