import {
  createPrivateKey, createPublicKey, generateKeyPairSync, sign as opensslSign, verify as opensslVerify,
} from 'node:crypto';
import { DeskError, exactKeys, fields, identifier, list, sha, text } from '../episode/inputs.js';

export type KeyRole = 'issuer' | 'vendor';

export interface KeyEntry {
  role: KeyRole;
  name: string;
  publicKey: string;
}

export interface KeyRegistry {
  schema: 1;
  keys: KeyEntry[];
}

export interface KeyPairFile {
  schema: 1;
  role: KeyRole;
  name: string;
  publicKey: string;
  privateKey: string;
}

const PUBLIC_KEY_PATTERN = /^[0-9a-f]{32,2048}$/u;
const PRIVATE_KEY_PATTERN = /^[0-9a-f]{32,2048}$/u;

export function spkiHex(key: { export(options: { format: 'der'; type: 'spki' }): Buffer }): string {
  return key.export({ format: 'der', type: 'spki' }).toString('hex');
}

function role(value: unknown, path: string): KeyRole {
  if (value !== 'issuer' && value !== 'vendor') {
    throw new DeskError('invalid_choice', path + ' 须为 issuer 或 vendor');
  }
  return value;
}

export function readKeyEntry(value: unknown, path: string): KeyEntry {
  const row = fields(value, path);
  exactKeys(row, ['role', 'name', 'publicKey'], path);
  const key = text(row.publicKey, path + ' 公钥', 2048);
  if (!PUBLIC_KEY_PATTERN.test(key)) {
    throw new DeskError('invalid_key', path + ' 公钥须为 SPKI DER 的十六进制编码');
  }
  return { role: role(row.role, path + ' 角色'), name: identifier(row.name, path + ' 名称'), publicKey: key };
}

export function readRegistry(value: unknown): KeyRegistry {
  const row = fields(value, '密钥登记册');
  exactKeys(row, ['schema', 'keys'], '密钥登记册');
  if (row.schema !== 1) {
    throw new DeskError('registry_schema', '不支持此密钥登记册版本');
  }
  const keys = list(row.keys, '密钥登记', 64, 0).map((entry, index) => readKeyEntry(entry, '密钥 ' + (index + 1)));
  const names = new Set<string>();
  const materials = new Set<string>();
  for (const entry of keys) {
    if (names.has(entry.name) || materials.has(entry.publicKey)) {
      throw new DeskError('duplicate_key', '密钥登记册中的名称或公钥重复');
    }
    names.add(entry.name);
    materials.add(entry.publicKey);
  }
  return { schema: 1, keys };
}

export function readKeyPairFile(value: unknown): KeyPairFile {
  const row = fields(value, '密钥文件');
  exactKeys(row, ['schema', 'role', 'name', 'publicKey', 'privateKey'], '密钥文件');
  if (row.schema !== 1) {
    throw new DeskError('keyfile_schema', '不支持此密钥文件版本');
  }
  const entry = readKeyEntry({ role: row.role, name: row.name, publicKey: row.publicKey }, '密钥文件');
  const privateKey = text(row.privateKey, '私钥', 2048);
  if (!PRIVATE_KEY_PATTERN.test(privateKey)) {
    throw new DeskError('invalid_key', '私钥须为 PKCS#8 DER 的十六进制编码');
  }
  return { schema: 1, ...entry, privateKey };
}

export class KeyBook {
  private readonly byName = new Map<string, KeyEntry>();

  constructor(registry: KeyRegistry) {
    for (const entry of registry.keys) {
      this.byName.set(entry.name, entry);
    }
  }

  require(name: string, expected: KeyRole): KeyEntry {
    const entry = this.byName.get(name);
    if (!entry) {
      throw new DeskError('unknown_signer', '密钥登记册中没有该签署方 ' + name);
    }
    if (entry.role !== expected) {
      throw new DeskError('signer_role', name + ' 的角色不是 ' + expected);
    }
    return entry;
  }

  get(hex: string): KeyEntry | undefined {
    for (const entry of this.byName.values()) {
      if (entry.publicKey === hex) {
        return entry;
      }
    }
    return undefined;
  }
}

function publicKeyFromHex(hex: string) {
  let key;
  try {
    key = createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
  } catch {
    throw new DeskError('invalid_key', '公钥无法解析为 Ed25519 SPKI');
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new DeskError('invalid_key', '只接受 Ed25519 公钥');
  }
  return key;
}

function privateKeyFromHex(hex: string) {
  let key;
  try {
    key = createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8' });
  } catch {
    throw new DeskError('invalid_key', '私钥无法解析为 Ed25519 PKCS#8');
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new DeskError('invalid_key', '只接受 Ed25519 私钥');
  }
  return key;
}

/** 对规范化（键序固定）的待签内容计算 SHA-256 并做 Ed25519 签名。 */
export function signDetached(privateKeyHex: string, content: unknown): string {
  const key = privateKeyFromHex(privateKeyHex);
  return opensslSign(null, Buffer.from(sha(content), 'hex'), key).toString('hex');
}

/** 用登记册中的公钥核验分离签名；公钥角色须与调用方要求一致。 */
export function verifyDetached(book: KeyBook, signerName: string, expected: KeyRole, content: unknown, signature: string): void {
  const entry = book.require(signerName, expected);
  if (!/^[0-9a-f]{128}$/u.test(text(signature, '签名', 512))) {
    throw new DeskError('invalid_signature', '签名须为 64 字节 Ed25519 的十六进制编码');
  }
  let valid = false;
  try {
    valid = opensslVerify(
      null,
      Buffer.from(sha(content), 'hex'),
      publicKeyFromHex(entry.publicKey),
      Buffer.from(signature, 'hex'),
    );
  } catch {
    valid = false;
  }
  if (!valid) {
    throw new DeskError('bad_signature', '签名与内容或登记公钥不符：' + signerName);
  }
}

export function generateKeyPair(role: KeyRole, name: string): KeyPairFile {
  const pair = generateKeyPairSync('ed25519');
  const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('hex');
  const privateKey = pair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('hex');
  return {
    schema: 1,
    role,
    name: identifier(name, '名称'),
    publicKey,
    privateKey,
  };
}

export function registryFromPairs(files: KeyPairFile[]): KeyRegistry {
  return {
    schema: 1,
    keys: files.map(file => ({ role: file.role, name: file.name, publicKey: file.publicKey })),
  };
}
