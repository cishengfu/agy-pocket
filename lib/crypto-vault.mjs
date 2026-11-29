import crypto from 'node:crypto';

const MAGIC = Buffer.from('AGYP', 'ascii');
const RAW_KEY_MAGIC = Buffer.from('AGYK', 'ascii');
const BINARY_VERSION = 1;
const JSON_SCHEMA_VERSION = 1;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function assertPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('主口令不能为空');
  }
}

function deriveKey(passphrase, salt, params = SCRYPT_PARAMS) {
  return crypto.scryptSync(Buffer.from(passphrase, 'utf8'), salt, KEY_BYTES, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: params.maxmem || 64 * 1024 * 1024,
  });
}

/**
 * 使用单口令（scrypt + AES-256-GCM）加密任意 Buffer。
 * 二进制布局：[4B "AGYP"][1B version=1][16B salt][12B iv][16B authTag][ciphertext...]
 * @param {Buffer|Uint8Array} plainBuf
 * @param {string} passphrase
 * @returns {Buffer}
 */
export function encryptBuffer(plainBuf, passphrase) {
  assertPassphrase(passphrase);
  const input = Buffer.isBuffer(plainBuf) ? plainBuf : Buffer.from(plainBuf);
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey(passphrase, salt);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(input), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([MAGIC, Buffer.from([BINARY_VERSION]), salt, iv, tag, encrypted]);
}

/**
 * 解密 encryptBuffer 生成的密文 Buffer；口令错误或密文遭篡改时抛出明确中文错误。
 * @param {Buffer|Uint8Array} packedBuf
 * @param {string} passphrase
 * @returns {Buffer}
 */
export function decryptBuffer(packedBuf, passphrase) {
  assertPassphrase(passphrase);
  const buf = Buffer.isBuffer(packedBuf) ? packedBuf : Buffer.from(packedBuf);
  const headerLen = MAGIC.length + 1 + SALT_BYTES + IV_BYTES + TAG_BYTES;
  if (buf.length < headerLen) {
    throw new Error('加密快照损坏：数据长度不足');
  }
  if (!buf.subarray(0, 4).equals(MAGIC)) {
    throw new Error('加密快照格式无效：缺少 AGYP 魔数头');
  }
  const version = buf[4];
  if (version !== BINARY_VERSION) {
    throw new Error(`不支持的加密快照版本：${version}`);
  }

  let offset = 5;
  const salt = buf.subarray(offset, offset + SALT_BYTES);
  offset += SALT_BYTES;
  const iv = buf.subarray(offset, offset + IV_BYTES);
  offset += IV_BYTES;
  const tag = buf.subarray(offset, offset + TAG_BYTES);
  offset += TAG_BYTES;
  const ciphertext = buf.subarray(offset);

  const key = deriveKey(passphrase, salt);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('保险箱解密失败：口令错误或密文已被篡改');
  }
}

/**
 * 将 JSON 对象加密为可序列化信封对象（用于 vault.enc.json）。
 * @param {unknown} data
 * @param {string} passphrase
 */
export function encryptJson(data, passphrase) {
  assertPassphrase(passphrase);
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey(passphrase, salt);
  const plain = Buffer.from(JSON.stringify(data), 'utf8');

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    schemaVersion: JSON_SCHEMA_VERSION,
    kdf: 'scrypt',
    kdfParams: { N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p },
    cipher: 'aes-256-gcm',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/**
 * 解密 encryptJson 生成的信封对象。
 * @param {any} envelope
 * @param {string} passphrase
 * @returns {any}
 */
export function decryptJson(envelope, passphrase) {
  assertPassphrase(passphrase);
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('保险箱信封格式无效');
  }
  if (
    envelope.schemaVersion !== JSON_SCHEMA_VERSION ||
    envelope.kdf !== 'scrypt' ||
    envelope.cipher !== 'aes-256-gcm'
  ) {
    throw new Error(
      `不支持的保险箱格式或加密算法：${envelope.schemaVersion}/${envelope.kdf}/${envelope.cipher}`
    );
  }

  const kp = envelope.kdfParams;
  if (
    !kp ||
    typeof kp !== 'object' ||
    !Number.isSafeInteger(kp.N) ||
    !Number.isSafeInteger(kp.r) ||
    !Number.isSafeInteger(kp.p) ||
    kp.N !== SCRYPT_PARAMS.N ||
    kp.r !== SCRYPT_PARAMS.r ||
    kp.p !== SCRYPT_PARAMS.p
  ) {
    throw new Error('保险箱 KDF 参数无效或不受支持');
  }

  let salt;
  let iv;
  let tag;
  let ciphertext;
  try {
    salt = Buffer.from(String(envelope.salt || ''), 'base64');
    iv = Buffer.from(String(envelope.iv || ''), 'base64');
    tag = Buffer.from(String(envelope.tag || ''), 'base64');
    ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64');
  } catch {
    throw new Error('保险箱信封编码损坏');
  }

  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error('保险箱参数长度无效');
  }

  const key = deriveKey(passphrase, salt, SCRYPT_PARAMS);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(plain.toString('utf8'));
  } catch {
    throw new Error('保险箱解密失败：口令错误或内容已被篡改');
  }
}

/**
 * 使用一次性 32 字节原始密钥（AES-256-GCM）加密任意 Buffer。
 * 二进制布局：[4B "AGYK"][1B version=1][12B iv][16B authTag][ciphertext...]
 * @param {Buffer|Uint8Array} plainBuf
 * @param {Buffer|Uint8Array} rawKey
 * @returns {Buffer}
 */
export function encryptBufferWithRawKey(plainBuf, rawKey) {
  const key = Buffer.isBuffer(rawKey) ? rawKey : Buffer.from(rawKey || []);
  if (key.length !== KEY_BYTES) {
    throw new Error(`宿主备份加密密钥长度无效：期望 ${KEY_BYTES} 字节`);
  }
  const input = Buffer.isBuffer(plainBuf) ? plainBuf : Buffer.from(plainBuf);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(input), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([RAW_KEY_MAGIC, Buffer.from([BINARY_VERSION]), iv, tag, encrypted]);
}

/**
 * 使用一次性 32 字节原始密钥解密 encryptBufferWithRawKey 生成的密文。
 * @param {Buffer|Uint8Array} packedBuf
 * @param {Buffer|Uint8Array} rawKey
 * @returns {Buffer}
 */
export function decryptBufferWithRawKey(packedBuf, rawKey) {
  const key = Buffer.isBuffer(rawKey) ? rawKey : Buffer.from(rawKey || []);
  if (key.length !== KEY_BYTES) {
    throw new Error(`宿主备份解密密钥长度无效：期望 ${KEY_BYTES} 字节`);
  }
  const buf = Buffer.isBuffer(packedBuf) ? packedBuf : Buffer.from(packedBuf);
  const headerLen = RAW_KEY_MAGIC.length + 1 + IV_BYTES + TAG_BYTES;
  if (buf.length < headerLen) {
    throw new Error('加密宿主备份损坏：数据长度不足');
  }
  if (!buf.subarray(0, 4).equals(RAW_KEY_MAGIC)) {
    throw new Error('加密宿主备份格式无效：缺少 AGYK 魔数头');
  }
  const version = buf[4];
  if (version !== BINARY_VERSION) {
    throw new Error(`不支持的加密宿主备份版本：${version}`);
  }
  let offset = 5;
  const iv = buf.subarray(offset, offset + IV_BYTES);
  offset += IV_BYTES;
  const tag = buf.subarray(offset, offset + TAG_BYTES);
  offset += TAG_BYTES;
  const ciphertext = buf.subarray(offset);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('宿主备份解密失败：密钥不匹配或密文已被篡改');
  }
}
