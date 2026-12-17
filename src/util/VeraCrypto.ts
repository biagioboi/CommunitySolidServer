import type { KeyObject } from 'crypto';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
} from 'crypto';

/**
 * Cryptographic building blocks of the VERA non-repudiable release (paper Section 3.1, ProVerif model
 * `didcomm_ver_upd_agreement_complete_23nov.pv`).
 *
 * The same definitions are mirrored in `demo-app/src/vera-crypto.js` and `demo-ttp/src/vera-crypto.js`
 * of the DIDCommNonRepudiationProtocol repository: CSS, App and TTP must compute byte-identical values
 * for E, Y, h, h_K and C, so any change here has to be applied there too.
 *
 *  - E   = AEAD_{K_R}(R, salt)
 *  - Y   = kid . AEAD_{K_ttp}(K_R, DID_A, n_c, H(E))
 *  - h   = H(R, salt)
 *  - h_K = H(K_R)
 *  - C   = H(DID_V, DID_A, DID_U, URI, n_c, H(E), Y, h, h_K)
 *
 * Non-repudiable write (paper Section 2.3.3): the App is the originator and the server the recipient, so
 * the roles are swapped and K_ttp is the one the App shares with the TTP (K_at). Separate tags keep a
 * write Y/C from ever being accepted as a read one, and vice versa.
 *  - Y_w = kid . AEAD_{K_at}(K_W, DID_V, n_c, H(E))
 *  - C_w = H(DID_A, DID_V, DID_U, URI, n_c, H(E), Y_w, h, h_K)
 */

const AEAD_ALGORITHM = 'aes-256-gcm';
const AEAD_NONCE_LENGTH = 12;
const AEAD_TAG_LENGTH = 16;
const KEY_LENGTH = 32;
// DER prefix of an X25519 SubjectPublicKeyInfo, followed by the 32-byte raw public key.
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

// Domain-separation tags, playing the role of tag_resenc, tag_enc_k15, tag_C, ... in the ProVerif model.
const TAG_E = 'VERA-E';
const TAG_Y = 'VERA-Y';
const TAG_H = 'VERA-h';
const TAG_C = 'VERA-C';
const TAG_KTTP = 'VERA-Kttp';
export const TAG_KEX_CSS = 'VERA-KEX-CSS';
export const TAG_KEX_TTP = 'VERA-KEX-TTP';
export const TAG_TTP_RECEIPT = 'VERA-M17';
const TAG_Y_WRITE = 'VERA-Yw';
const TAG_C_WRITE = 'VERA-Cw';
export const TAG_TTP_WRITE_RECEIPT = 'VERA-W7';

export interface TtpKey {
  kid: string;
  key: Buffer;
}

export interface EncryptedResource {
  kR: Buffer;
  salt: string;
  E: string;
  hE: string;
  h: string;
  hK: string;
}

export interface CommitmentInput {
  didV: string;
  didA: string;
  didU: string;
  uri: string;
  nc: string;
  hE: string;
  Y: string;
  h: string;
  hK: string;
}

export interface EphemeralKeyPair {
  privateKey: KeyObject;
  publicKey: string;
}

export function toBase64Url(data: Uint8Array): string {
  // Node's native codec: same output as replacing +/ with -_ and dropping the padding, without
  // three regex passes over E, which dominated the cost of encrypting large resources.
  return Buffer.from(data).toString('base64url');
}

export function fromBase64Url(value: string): Buffer {
  // Accepts unpadded base64url (and plain base64) like the previous regex-based decoding.
  return Buffer.from(value, 'base64url');
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function seal(key: Uint8Array, plaintext: Uint8Array, tag: string): string {
  const nonce = randomBytes(AEAD_NONCE_LENGTH);
  const cipher = createCipheriv(AEAD_ALGORITHM, key, nonce, { authTagLength: AEAD_TAG_LENGTH });
  cipher.setAAD(Buffer.from(tag, 'utf8'));
  const ciphertext = Buffer.concat([ cipher.update(plaintext), cipher.final() ]);
  return toBase64Url(Buffer.concat([ nonce, ciphertext, cipher.getAuthTag() ]));
}

export function open(key: Uint8Array, sealed: string, tag: string): Buffer {
  const bytes = fromBase64Url(sealed);
  if (bytes.length < AEAD_NONCE_LENGTH + AEAD_TAG_LENGTH) {
    throw new Error('The sealed value is too short.');
  }
  const nonce = bytes.subarray(0, AEAD_NONCE_LENGTH);
  const ciphertext = bytes.subarray(AEAD_NONCE_LENGTH, bytes.length - AEAD_TAG_LENGTH);
  const decipher = createDecipheriv(AEAD_ALGORITHM, key, nonce, { authTagLength: AEAD_TAG_LENGTH });
  decipher.setAAD(Buffer.from(tag, 'utf8'));
  decipher.setAuthTag(bytes.subarray(bytes.length - AEAD_TAG_LENGTH));
  return Buffer.concat([ decipher.update(ciphertext), decipher.final() ]);
}

export function hashCiphertext(E: string): string {
  return sha256Hex(fromBase64Url(E));
}

export function hashSaltedResource(resource: string, salt: string): string {
  return sha256Hex(JSON.stringify([ TAG_H, resource, salt ]));
}

export function hashKey(kR: Uint8Array): string {
  return sha256Hex(kR);
}

export function computeCommitment(input: CommitmentInput): string {
  return sha256Hex(JSON.stringify([
    TAG_C, input.didV, input.didA, input.didU, input.uri, input.nc, input.hE, input.Y, input.h, input.hK,
  ]));
}

/**
 * Commitment of a non-repudiable write: same fields as C, with the originator (the App) first.
 */
export function computeWriteCommitment(input: CommitmentInput): string {
  return sha256Hex(JSON.stringify([
    TAG_C_WRITE, input.didA, input.didV, input.didU, input.uri, input.nc, input.hE, input.Y, input.h, input.hK,
  ]));
}

/**
 * Decrypts E with the released key and checks it against h. Throws if the key is wrong, E was
 * tampered with, or the plaintext does not match the commitment h.
 */
export function decryptResource(E: string, key: Uint8Array, h: string): { resource: string; salt: string } {
  const { resource, salt } = JSON.parse(open(key, E, TAG_E).toString('utf8'));
  if (typeof resource !== 'string' || typeof salt !== 'string') {
    throw new Error('The decrypted resource is malformed.');
  }
  if (hashSaltedResource(resource, salt) !== h) {
    throw new Error('The decrypted resource does not match the commitment h.');
  }
  return { resource, salt };
}

/**
 * Generates fresh K_R and salt, and computes E, H(E), h and h_K for the given resource.
 */
export function encryptResource(resource: string): EncryptedResource {
  const kR = randomBytes(KEY_LENGTH);
  const salt = toBase64Url(randomBytes(KEY_LENGTH));
  const E = seal(kR, Buffer.from(JSON.stringify({ resource, salt }), 'utf8'), TAG_E);
  return {
    kR,
    salt,
    E,
    hE: hashCiphertext(E),
    h: hashSaltedResource(resource, salt),
    hK: hashKey(kR),
  };
}

/**
 * Wraps K_R under K_ttp, bound to the requesting app, the VPR nonce and the ciphertext.
 * The key id is prepended so the TTP knows which K_ttp opens it.
 */
export function wrapKey(ttpKey: TtpKey, kR: Uint8Array, didA: string, nc: string, hE: string): string {
  const plaintext = Buffer.from(JSON.stringify({ kR: toBase64Url(kR), didA, nc, hE }), 'utf8');
  return `${ttpKey.kid}.${seal(ttpKey.key, plaintext, TAG_Y)}`;
}

export function generateEphemeralKeyPair(): EphemeralKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return { privateKey, publicKey: toBase64Url(spki.subarray(X25519_SPKI_PREFIX.length)) };
}

/**
 * The bytes signed by each party during the K_ttp exchange (m10/m11 in the ProVerif model).
 */
export function keyExchangePayload(tag: string, did: string, ...publicKeys: string[]): Buffer {
  return Buffer.from(JSON.stringify([ tag, did, ...publicKeys ]), 'utf8');
}

/**
 * Derives K_ttp = HKDF(X25519(own, peer)), salted with both ephemeral public keys (CSS first).
 */
export function deriveTtpKey(privateKey: KeyObject, peerPublicKey: string, cssPublicKey: string,
  ttpPublicKey: string): TtpKey {
  const publicKey = createPublicKey({
    key: Buffer.concat([ X25519_SPKI_PREFIX, fromBase64Url(peerPublicKey) ]),
    format: 'der',
    type: 'spki',
  });
  const shared = diffieHellman({ privateKey, publicKey });
  const salt = Buffer.concat([ fromBase64Url(cssPublicKey), fromBase64Url(ttpPublicKey) ]);
  // HKDF-SHA256 (RFC 5869) with a single output block.
  const prk = createHmac('sha256', salt).update(shared).digest();
  const key = createHmac('sha256', prk).update(Buffer.concat([ Buffer.from(TAG_KTTP, 'utf8'), Buffer.from([ 1 ]) ]))
    .digest();
  return { kid: sha256Hex(salt).slice(0, 32), key };
}

export function splitKid(sealedWithKid: string): { kid: string; sealed: string } {
  const separator = sealedWithKid.indexOf('.');
  if (separator <= 0) {
    throw new Error('The value does not carry a K_ttp key id.');
  }
  return { kid: sealedWithKid.slice(0, separator), sealed: sealedWithKid.slice(separator + 1) };
}
