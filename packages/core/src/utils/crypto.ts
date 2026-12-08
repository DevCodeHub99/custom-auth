import bcrypt from 'bcryptjs';

const ENCRYPTED_SECRET_PREFIX = 'enc:v1:';
const AES_KEY_DOMAIN = 'custom-auth:aes-gcm:v1:';

type NodeCryptoModule = typeof import('crypto');

function getNodeCrypto(): NodeCryptoModule | null {
  if (typeof process === 'undefined' || typeof require !== 'function') {
    return null;
  }
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require('crypto') as NodeCryptoModule;
  } catch {
    return null;
  }
}

function getRandomBytes(byteLength: number): Uint8Array {
  const bytes = new Uint8Array(byteLength);
  if (typeof globalThis !== 'undefined' && globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
    return bytes;
  }
  const nodeCrypto = getNodeCrypto();
  if (!nodeCrypto) {
    throw new Error('No cryptographic random generator is available in this runtime.');
  }
  bytes.set(nodeCrypto.randomBytes(byteLength));
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  if (typeof btoa === 'function') {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const chunk = bytes.subarray(i, i + chunkSize);
      binary += String.fromCharCode(...chunk);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64url');
  }
  throw new Error('Base64URL encoding is not supported in this runtime.');
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (typeof atob === 'function') {
    const base64 = input.replace(/-/g, '+').replace(/_/g, '/');
    const padLength = (4 - (base64.length % 4)) % 4;
    const padded = base64 + '='.repeat(padLength);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(input, 'base64url'));
  }
  throw new Error('Base64URL decoding is not supported in this runtime.');
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  return buf;
}

export async function sha256Bytes(value: string): Promise<Uint8Array> {
  const encoded = new TextEncoder().encode(value);
  if (typeof globalThis !== 'undefined' && globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(encoded));
    return new Uint8Array(digest);
  }
  const nodeCrypto = getNodeCrypto();
  if (!nodeCrypto) {
    throw new Error('SHA-256 hashing is not supported in this runtime.');
  }
  return new Uint8Array(nodeCrypto.createHash('sha256').update(encoded).digest());
}

/**
 * Computes a lowercase hexadecimal SHA-256 digest of the input string.
 * Uses Web Crypto (`crypto.subtle.digest`) with a Node `crypto` fallback.
 */
export async function sha256Hex(value: string): Promise<string> {
  const bytes = await sha256Bytes(value);
  return bytesToHex(bytes);
}

export function isEncryptedSecret(value: string): boolean {
  return value.startsWith(ENCRYPTED_SECRET_PREFIX);
}

/**
 * Encrypts a sensitive secret (e.g. MFA TOTP secret) using AES-256-GCM
 * with a domain-separated SHA-256 key derived from `keyMaterial`.
 * Output format: `enc:v1:<iv_base64url>:<ciphertext_and_tag_base64url>`.
 */
export async function encryptSecret(plaintext: string, keyMaterial: string): Promise<string> {
  if (!keyMaterial) {
    throw new Error('Encryption key material is required.');
  }

  const keyBytes = await sha256Bytes(`${AES_KEY_DOMAIN}${keyMaterial}`);
  const iv = getRandomBytes(12);
  const encodedPlaintext = new TextEncoder().encode(plaintext);

  if (typeof globalThis !== 'undefined' && globalThis.crypto?.subtle) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(keyBytes),
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );
    const cipherBuffer = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv) },
      cryptoKey,
      toArrayBuffer(encodedPlaintext)
    );
    return `${ENCRYPTED_SECRET_PREFIX}${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(cipherBuffer))}`;
  }

  const nodeCrypto = getNodeCrypto();
  if (!nodeCrypto) {
    throw new Error('AES-GCM encryption is not supported in this runtime.');
  }
  const cipher = nodeCrypto.createCipheriv('aes-256-gcm', keyBytes, iv);
  const encrypted = Buffer.concat([cipher.update(encodedPlaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = new Uint8Array(encrypted.length + tag.length);
  combined.set(encrypted, 0);
  combined.set(tag, encrypted.length);
  return `${ENCRYPTED_SECRET_PREFIX}${bytesToBase64Url(iv)}:${bytesToBase64Url(combined)}`;
}

/**
 * Decrypts a secret produced by `encryptSecret`.
 * Throws if the format is invalid, key is wrong, or authentication tag fails.
 */
export async function decryptSecret(encrypted: string, keyMaterial: string): Promise<string> {
  if (!keyMaterial) {
    throw new Error('Decryption key material is required.');
  }
  if (!isEncryptedSecret(encrypted)) {
    throw new Error('Invalid encrypted secret format.');
  }

  const parts = encrypted.slice(ENCRYPTED_SECRET_PREFIX.length).split(':');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('Malformed encrypted secret payload.');
  }

  const iv = base64UrlToBytes(parts[0]);
  const cipherWithTag = base64UrlToBytes(parts[1]);
  if (iv.length !== 12 || cipherWithTag.length < 16) {
    throw new Error('Invalid encrypted secret parameters.');
  }

  const keyBytes = await sha256Bytes(`${AES_KEY_DOMAIN}${keyMaterial}`);

  if (typeof globalThis !== 'undefined' && globalThis.crypto?.subtle) {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(keyBytes),
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );
    const plainBuffer = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv) },
      cryptoKey,
      toArrayBuffer(cipherWithTag)
    );
    return new TextDecoder().decode(plainBuffer);
  }

  const nodeCrypto = getNodeCrypto();
  if (!nodeCrypto) {
    throw new Error('AES-GCM decryption is not supported in this runtime.');
  }
  const ciphertext = cipherWithTag.subarray(0, cipherWithTag.length - 16);
  const authTag = cipherWithTag.subarray(cipherWithTag.length - 16);
  const decipher = nodeCrypto.createDecipheriv('aes-256-gcm', keyBytes, iv);
  decipher.setAuthTag(authTag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plain.toString('utf8');
}

/**
 * @param rounds — bcrypt work factor (default 10, configurable via AuthConfig.bcrypt.rounds)
 */
export async function hashPassword(password: string, rounds = 10): Promise<string> {
  return bcrypt.hash(password, rounds);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

/**
 * Generates a cryptographically secure random token.
 * Uses Web Crypto API (available in Node 19+, browsers, Edge, Deno, Bun).
 */
export function generateToken(byteLength: number = 32): string {
  return bytesToHex(getRandomBytes(byteLength));
}

/**
 * Constant-time string comparison — prevents timing oracle attacks.
 *
 * Standard string equality (===) short-circuits on the first differing
 * character, leaking timing information. Use this for comparing secrets,
 * CSRF state tokens, and any security-sensitive values.
 *
 * Works in all environments that provide Web Crypto (Node 19+, browsers,
 * Edge, Deno, Bun). Falls back to a pure-JS constant-time impl in older Node.
 *
 * @returns true only when a and b are equal AND the same byte-length
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const aBytes = enc.encode(a);
  const bBytes = enc.encode(b);

  const nodeCrypto = getNodeCrypto();
  if (nodeCrypto) {
    if (aBytes.length !== bBytes.length) {
      const padded = new Uint8Array(aBytes.length);
      nodeCrypto.timingSafeEqual(aBytes, padded);
      return false;
    }
    return nodeCrypto.timingSafeEqual(aBytes, bBytes);
  }

  if (aBytes.length !== bBytes.length) {
    let dummy = 0;
    for (let i = 0; i < aBytes.length; i++) dummy |= aBytes[i] ^ aBytes[i];
    return false && dummy === 0;
  }

  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

/**
 * Generates a cryptographically secure 6-digit numeric OTP without modulo bias.
 */
export function generateOtpCode(): string {
  const maxUnbiased = 4_294_000_000; // largest multiple of 1_000_000 <= 2^32
  while (true) {
    const bytes = getRandomBytes(4);
    const val = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    if (val < maxUnbiased) {
      return (val % 1_000_000).toString().padStart(6, '0');
    }
  }
}
