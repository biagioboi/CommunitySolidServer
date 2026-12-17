import type { BaseEvent } from '@credo-ts/core';
import type { DidCommConnectionStateChangedEvent, DidCommRequestPresentationV2Message } from '@credo-ts/didcomm';
import { DidCommConnectionEventTypes, DidCommDidExchangeState } from '@credo-ts/didcomm';
import { getLoggerFor } from 'global-logger-factory';
import {Initializer} from './Initializer';
import {VcAuthorizingHttpHandler} from "../server/VcAuthorizingHttpHandler";
import {RequestParser} from '../http/input/RequestParser';
import type { JwsGraphService } from '../audit/JwsGraphService';
import type { ResponseDescription } from '../http/output/response/ResponseDescription';

import type { VeraAgent, VerifiedCommitmentCredential } from './VeraAgent';
import {
  createVeraAgent,
  importDidWeb,
  issueCommitmentCredential,
  NRR_TAG,
  setServerAgent,
  signWithDid,
  verifyCommitmentCredential,
  verifyDidSignature,
} from './VeraAgent';
import fetch from 'cross-fetch';
import type { TtpKey } from '../util/VeraCrypto';
import {
  computeCommitment,
  computeWriteCommitment,
  decryptResource,
  deriveTtpKey,
  encryptResource,
  fromBase64Url,
  hashCiphertext,
  hashKey,
  generateEphemeralKeyPair,
  keyExchangePayload,
  TAG_KEX_CSS,
  TAG_KEX_TTP,
  toBase64Url,
  wrapKey,
} from '../util/VeraCrypto';

/**
 * A class that can be used to instantiate and start a server based on a Component.js configuration.
 */



export interface AgentInitializerArgs {
  operationHandler: VcAuthorizingHttpHandler;
  requestParser: RequestParser;
  jwsGraphService: JwsGraphService;
  /**
   * Base URL of the TTP API, used for the K_ttp setup exchange.
   */
  ttpApiBase?: string;
  /**
   * did:web of the TTP, used to authenticate its half of the K_ttp exchange.
   */
  ttpDid?: string;
  /**
   * How long the server waits for the App to release K_W after sending the NRR of a non-repudiable
   * write, before turning to the TTP (w5). Defaults to 30 seconds.
   */
  nrWriteTimeoutMs?: number;
}

/**
 * Identities and nonce a non-repudiable release is bound to: they enter the commitment C.
 */
export interface NonRepudiableReleaseContext {
  /** DID of the requesting app (acp:client). */
  didA: string;
  /** DID of the user (acp:agent). */
  didU: string;
  /** The requested resource, as the target of the VPR. */
  uri: string;
  /** The VPR challenge n_c. */
  nc: string;
}

/**
 * What the CSS sends to the app (m12): C itself is not sent, the app recomputes it.
 */
export interface NonRepudiableRelease {
  E: string;
  Y: string;
  h: string;
  hK: string;
  nro: unknown;
}

interface PendingRelease extends NonRepudiableReleaseContext {
  commitment: string;
  kR: Buffer;
}

/**
 * What the App sends in a non-repudiable write (w1), besides E which travels in the body:
 * Y_w, h, h_K, the NRO on C_w, and the content type of the resource inside E.
 */
export interface NonRepudiableWriteSubmission {
  Y: string;
  h: string;
  hK: string;
  nro: unknown;
  contentType?: string;
}

/**
 * Applies the write once the resource has been decrypted and checked against h.
 */
export type ApplyWrite = (resource: string) => Promise<ResponseDescription>;

interface PendingWrite extends NonRepudiableReleaseContext {
  commitment: string;
  E: string;
  hE: string;
  Y: string;
  h: string;
  hK: string;
  nro: unknown;
  nrr: unknown;
  apply: ApplyWrite;
  timer?: NodeJS.Timeout;
}

interface ProofRequestOptions {
  outOfBandId: string;
  challenge: string;
  acp: {
    target: string;
    issuer?: string;
    client?: string;
    agent?: string;
  };
}

const DEFAULT_TTP_API_BASE = 'http://demo-ttp:8082';
const DEFAULT_NR_WRITE_TIMEOUT_MS = 30_000;
const NRO_CREDENTIAL_TYPE = 'NonRepudiableOrigin';
const NRR_CREDENTIAL_TYPE = 'NonRepudiableDestination';
const DEFAULT_TTP_DID = 'did:web:raw.githubusercontent.com:biagioboi:DKGNonRepudiation:main:demo-ttp:config';
const DEFAULT_PRESENTATION_REQUEST_DOMAIN = 'https://bboi.solidcommunity.net/definition/ourProtocol#test';
const NON_REPUDIATION_CONTEXT_URL = 'https://secureapp.solidcommunity.net/public/NonRepudiationContext.jsonld';

export class AgentInitializer extends Initializer {
  protected readonly logger = getLoggerFor(this);
  private readonly agent: VeraAgent;
  public did: string;
  // Verification method of this server's did:web, set once its key is imported into the KMS.
  private verificationMethodId = '';
  public operationHandler: VcAuthorizingHttpHandler;
  private readonly requestParser: RequestParser;
  private readonly jwsGraphService: JwsGraphService;
  // Releases waiting for the app's NRR, keyed by the commitment C.
  private readonly pendingReleases: Map<string, PendingRelease>;
  // Writes waiting for K_W (from the App or from the TTP), keyed by the commitment C_w.
  private readonly pendingWrites: Map<string, PendingWrite>;
  private readonly nrWriteTimeoutMs: number;
  private readonly ttpApiBase: string;
  private readonly ttpDid: string;
  private ttpKeyPromise?: Promise<TtpKey>;

  public constructor(args: AgentInitializerArgs) {
    super();
    this.agent = createVeraAgent({
      store: { id: 'CommunitySolidServerSecure-v07', key: 'solidserver000000000000000000010' },
      endpoints: [ 'http://solid-css:3015' ],
      inboundPort: 3015,
    });
    this.did = 'did:web:raw.githubusercontent.com:biagioboi:CommunitySolidServer:main';
    this.operationHandler = args.operationHandler;
    this.requestParser = args.requestParser;
    this.jwsGraphService = args.jwsGraphService;
    this.pendingReleases = new Map<string, PendingRelease>();
    this.pendingWrites = new Map<string, PendingWrite>();
    this.nrWriteTimeoutMs = args.nrWriteTimeoutMs ?? DEFAULT_NR_WRITE_TIMEOUT_MS;
    this.ttpApiBase = args.ttpApiBase ?? DEFAULT_TTP_API_BASE;
    this.ttpDid = args.ttpDid ?? DEFAULT_TTP_DID;
  }

  /**
     * A class that can be used to instantiate and start a server based on a Component.js configuration.
     */

  public createPresentationExchangeProofFormat(options: Omit<ProofRequestOptions, 'outOfBandId'>): Record<string, any> {
    return {
      '@context': [ 'https://bboi.solidcommunity.net/public/schemas/2024/presexchange.jsonld' ],
      type: [ 'VerifiablePresentationRequest' ],
      presentationDefinition: {
        id: '32f54163-7166-48f1-93d8-ff217bdb0653',
        input_descriptors: [
          {
            id: 'unisa_student',
            name: 'University of Salerno Demo',
            purpose: 'Demonstrate to be a student from the University of Salerno to access this POD',
            constraints: {
              fields: [
                {
                  path: [
                    '$.credentialSubject.degree',
                    '$.credentialSubject.claims.degree',
                  ],
                },
              ],
            },
          },
        ],
        format: {
          ldp_vc: {
            proof_type: [
              'JsonWebSignature2020',
              'Ed25519Signature2018',
              'EcdsaSecp256k1Signature2019',
              'RsaSignature2018',
            ],
          },
          ldp_vp: {
            proof_type: [ 'Ed25519Signature2018' ],
          },
          ldp: {
            proof_type: [ 'RsaSignature2018' ],
          },
        },
        requestACP: {
          type: [ 'ACPContext' ],
          target: options.acp.target,
          owner: this.did,
          issuer: options.acp.issuer,
          client: options.acp.client,
          agent: options.acp.agent,
        },
      },
      options: {
        challenge: options.challenge,
        domain: DEFAULT_PRESENTATION_REQUEST_DOMAIN,
      },
    };
  }

  public async createPresentationRequestPayload(options: Omit<ProofRequestOptions, 'outOfBandId'>):
  Promise<Record<string, unknown>> {
    const { message } = await this.agent.didcomm.proofs.createRequest({
      protocolVersion: 'v2',
      proofFormats: {
        presentationExchange: this.createPresentationExchangeProofFormat(options),
      },
    });

    const requestMessage = message as DidCommRequestPresentationV2Message;
    const presentationRequest = requestMessage.requestAttachments[0].data.json;
    if (!presentationRequest || typeof presentationRequest !== 'object' || Array.isArray(presentationRequest)) {
      throw new Error('Expected proof request attachment to contain a JSON object.');
    }
    return presentationRequest;
  }

  public async createDidCommAuthenticateHeader(options: Omit<ProofRequestOptions, 'outOfBandId'>):
  Promise<string> {
    const presentationRequest = await this.createPresentationRequestPayload(options);
    const encodedPresentationRequest = Buffer
      .from(JSON.stringify(presentationRequest), 'utf8')
      .toString('base64')
      .replace(/\+/gu, '-')
      .replace(/\//gu, '_')
      .replace(/=+$/u, '');

    return `didcomm proofRequest="${encodedPresentationRequest}"`;
  }


  /**
   * NRO generation (paper Section 3.3): generates fresh K_R and salt, computes E, Y, h, h_K and the
   * commitment C, and signs C in the NRO credential. K_R is kept server-side until a matching NRR is
   * verified via {@link releaseKeyForSignedResource}.
   */
  public async buildNonRepudiableRelease(context: NonRepudiableReleaseContext, plaintext: string):
  Promise<NonRepudiableRelease> {
    const ttpKey = await this.ensureTtpKey();
    const { kR, E, hE, h, hK } = encryptResource(plaintext);
    const Y = wrapKey(ttpKey, kR, context.didA, context.nc, hE);
    const commitment = computeCommitment({ didV: this.did, ...context, hE, Y, h, hK });
    const nro = await this.issueCommitmentCredential(context.didA, commitment, NRO_CREDENTIAL_TYPE);

    this.pendingReleases.set(commitment, { ...context, commitment, kR });
    this.logger.info(`Non-repudiable release of ${ context.uri } to ${ context.didA }, commitment ${ commitment }.`);
    return { E, Y, h, hK, nro };
  }

  /**
   * Verifies the app's NRR_1 on the commitment C of a pending release (m13), stores it as non-repudiation
   * evidence, and releases K_R (m14).
   */
  public async releaseKeyForSignedResource(nrr: unknown): Promise<{ keyForDecrypt: string }> {
    const verified = await this.verifyCommitmentCredential(nrr);
    // m13 carries NRR_1 = sig((NRR_tag_1, C), sk_A): NRR_2 / NRR_3 are only for the TTP.
    if (verified.nrrTag !== NRR_TAG.CSS || verified.trustedThirdParty !== undefined) {
      throw new Error('The NRR given to the server must be NRR_1.');
    }
    const pending = this.pendingReleases.get(verified.commitment);
    if (pending === undefined) {
      throw new Error(`No pending non-repudiable release for commitment ${ verified.commitment }.`);
    }
    if (verified.issuer !== pending.didA) {
      throw new Error('The NRR is not signed by the app the resource was released to.');
    }

    await this.storeEvidence(verified, pending.uri);
    this.pendingReleases.delete(verified.commitment);
    return { keyForDecrypt: toBase64Url(pending.kR) };
  }

  /**
   * Receives the NRR forwarded by the TTP after a TTP Resolution (m16 = NRR_i, i = 2, 3). It travels only
   * under the channel, not sealed under K_ttp and without the URI (the target of the request): the NRR must
   * carry one of the two tags given to the TTP and the DID of the TTP this server agreed K_ttp with.
   */
  public async acceptNrrFromTtp(nrr: unknown, uri: string): Promise<void> {
    const verified = await this.verifyCommitmentCredential(nrr);
    if (verified.nrrTag !== NRR_TAG.TTP_BEFORE_CSS && verified.nrrTag !== NRR_TAG.TTP_AFTER_CSS) {
      throw new Error('The NRR forwarded by the TTP must be NRR_2 or NRR_3.');
    }
    if (verified.trustedThirdParty !== this.ttpDid) {
      throw new Error('The NRR forwarded by the TTP is not bound to the TTP of this server.');
    }
    const pending = this.pendingReleases.get(verified.commitment);
    if (pending !== undefined && verified.issuer !== pending.didA) {
      throw new Error('The NRR forwarded by the TTP is not signed by the app the resource was released to.');
    }

    await this.storeEvidence(verified, pending?.uri ?? uri);
    this.pendingReleases.delete(verified.commitment);
    this.logger.info(`Stored NRR forwarded by the TTP for commitment ${ verified.commitment }.`);
  }

  /**
   * Non-repudiable write, NRO and NRR (paper Section 2.3.3, w1/w2): recomputes C_w from E and from the
   * submitted Y_w, h, h_K, checks that the NRO is a signature of the App on it, stores the NRO as evidence,
   * and answers with the NRR. The write is NOT applied: E is kept until K_W is released by the App
   * ({@link completeNonRepudiableWrite}) or, after a timeout, by the TTP ({@link resolveWriteViaTtp}).
   */
  public async acceptNonRepudiableWrite(context: NonRepudiableReleaseContext, E: string,
    submission: NonRepudiableWriteSubmission, apply: ApplyWrite): Promise<{ nrr: unknown; commitment: string }> {
    const { Y, h, hK, nro } = submission;
    for (const [ name, value ] of Object.entries({ E, Y, h, hK })) {
      if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`Missing ${ name } in the non-repudiable write.`);
      }
    }

    const hE = hashCiphertext(E);
    const commitment = computeWriteCommitment({ didV: this.did, ...context, hE, Y, h, hK });
    const verifiedNro = await this.verifyCommitmentCredential(nro);
    if (verifiedNro.issuer !== context.didA || verifiedNro.commitment !== commitment) {
      throw new Error('The NRO is not a signature of the app on C.');
    }
    if (this.pendingWrites.has(commitment)) {
      throw new Error(`A non-repudiable write with commitment ${ commitment } is already pending.`);
    }

    await this.storeEvidence(verifiedNro, context.uri);
    const nrr = await this.issueCommitmentCredential(context.didA, commitment, NRR_CREDENTIAL_TYPE);
    const pending: PendingWrite = { ...context, commitment, E, hE, Y, h, hK, nro, nrr, apply };
    // If the App never releases K_W, recover it from the TTP (w5/w6).
    pending.timer = setTimeout((): void => {
      this.resolveWriteViaTtp(commitment).catch((error: unknown): void => {
        this.logger.error(`TTP resolution of the write ${ commitment } failed: ${ (error as Error).message }`);
      });
    }, this.nrWriteTimeoutMs);
    pending.timer.unref?.();
    this.pendingWrites.set(commitment, pending);

    this.logger.info(`Non-repudiable write of ${ context.uri } by ${ context.didA } pending, commitment ${ commitment }.`);
    return { nrr, commitment };
  }

  /**
   * Non-repudiable write, w3/w4: the App releases K_W; the write is applied only if K_W matches h_K and
   * opens E into a resource matching h.
   */
  public async completeNonRepudiableWrite(commitment: string, key: string): Promise<ResponseDescription> {
    const pending = this.takePendingWrite(commitment);
    return this.applyPendingWrite(pending, fromBase64Url(key), 'app');
  }

  /**
   * Non-repudiable write, w5/w6: the App did not release K_W, so the server asks the TTP, presenting the
   * NRO, the NRR and the public components of C_w, but not E. The TTP forwards the NRR to the App (w7).
   */
  public async resolveWriteViaTtp(commitment: string): Promise<ResponseDescription> {
    const pending = this.takePendingWrite(commitment);
    this.logger.info(`K_W for ${ commitment } not released by the app, turning to the TTP.`);
    let key: Buffer;
    try {
      const response = await fetch(`${ this.ttpApiBase }/resolveWrite`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          didV: this.did,
          didA: pending.didA,
          didU: pending.didU,
          uri: pending.uri,
          nc: pending.nc,
          hE: pending.hE,
          Y: pending.Y,
          h: pending.h,
          hK: pending.hK,
          nro: pending.nro,
          nrr: pending.nrr,
        }),
      });
      const body = await response.json().catch((): Record<string, unknown> => ({})) as Record<string, unknown>;
      if (!response.ok || typeof body.keyForDecrypt !== 'string') {
        throw new Error(`The TTP did not release K_W (${ response.status }): ${ String(body.error ?? '') }`);
      }
      key = fromBase64Url(body.keyForDecrypt);
    } catch (error: unknown) {
      // Keep the write pending, so that the App can still release K_W itself.
      this.pendingWrites.set(commitment, pending);
      throw error;
    }
    return this.applyPendingWrite(pending, key, 'ttp');
  }

  // Removes the pending write, so that K_W can complete it only once (from the App or from the TTP).
  private takePendingWrite(commitment: string): PendingWrite {
    const pending = this.pendingWrites.get(commitment);
    if (pending === undefined) {
      throw new Error(`No pending non-repudiable write for commitment ${ commitment }.`);
    }
    this.pendingWrites.delete(commitment);
    clearTimeout(pending.timer);
    return pending;
  }

  private async applyPendingWrite(pending: PendingWrite, key: Buffer, releasedBy: 'app' | 'ttp'):
  Promise<ResponseDescription> {
    // A K_W that does not match h_K, or that does not open E into a resource matching h, means the App
    // sent inconsistent material: the write is dropped, and the NRR it holds is not valid evidence.
    if (hashKey(key) !== pending.hK) {
      throw new Error('The released key does not match h_K.');
    }
    const { resource } = decryptResource(pending.E, key, pending.h);
    const result = await pending.apply(resource);
    this.logger.info(`Non-repudiable write of ${ pending.uri } applied (K_W released by the ${ releasedBy }).`);
    return result;
  }

  public async sendTheProof(options: ProofRequestOptions): Promise<void> {
    const listener = async ({ payload }: BaseEvent): Promise<void> => {
      /* If you want, I can generate also a more professional VPR, using the agent */
      const connRecord = (payload as DidCommConnectionStateChangedEvent['payload']).connectionRecord;
      if (connRecord.state !== DidCommDidExchangeState.Completed || connRecord.outOfBandId !== options.outOfBandId) {
        return;
      }

      this.agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, listener);
      try {
        await this.agent.didcomm.proofs.requestProof({
          connectionId: connRecord.id,
          protocolVersion: 'v2',
          proofFormats: {
            presentationExchange: this.createPresentationExchangeProofFormat(options),
          },
        });
      } catch (error) {
        this.agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, listener);
        throw error;
      }
    };

    this.agent.events.on(DidCommConnectionEventTypes.DidCommConnectionStateChanged, listener);
  }

  public async handle(): Promise<void> {
    /* Function that generate the agent */
    this.logger.info('Trying to initialize');
    await this.initializeIssuerAgent();
  }

  // Imports the key of this server's did:web (Ed25519, from its seed) and the DID, resolved from the web.
  private async initializeIssuerAgent(): Promise<void> {
    await this.agent.initialize();
    const { verificationMethodId } = await importDidWeb(this.agent, this.did, 'afjdemoverysercure00000000000013');
    this.verificationMethodId = verificationMethodId;
    setServerAgent(this.agent);
    this.logger.info(`VERA agent ready as ${ this.did } (${ verificationMethodId })`);
  }

  private async ensureTtpKey(): Promise<TtpKey> {
    if (!this.ttpKeyPromise) {
      this.ttpKeyPromise = this.performTtpKeyExchange()
        .catch((error: unknown) => {
          this.ttpKeyPromise = undefined;
          throw error;
        });
    }

    return this.ttpKeyPromise;
  }

  /**
   * Setup phase (m10/m11 in the ProVerif model): authenticated ephemeral Diffie-Hellman with the TTP,
   * each half signed with the party's did:web key, yielding the long-term K_ttp.
   */
  private async performTtpKeyExchange(): Promise<TtpKey> {
    this.logger.info(`Establishing K_ttp with ${ this.ttpDid } via ${ this.ttpApiBase } ...`);
    const ephemeral = generateEphemeralKeyPair();
    const signature = await this.signWithDidKey(keyExchangePayload(TAG_KEX_CSS, this.did, ephemeral.publicKey));
    const response = await fetch(`${ this.ttpApiBase }/keyExchange`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ did: this.did, publicKey: ephemeral.publicKey, signature: toBase64Url(signature) }),
    });
    if (!response.ok) {
      throw new Error(`TTP key exchange failed with ${ response.status }: ${ await response.text() }`);
    }

    const body = await response.json() as Record<string, unknown>;
    if (body.did !== this.ttpDid || typeof body.publicKey !== 'string' || typeof body.signature !== 'string') {
      throw new Error('Malformed TTP key exchange response.');
    }
    const signedByTtp = await this.verifyDidSignature(
      this.ttpDid,
      keyExchangePayload(TAG_KEX_TTP, this.ttpDid, body.publicKey, ephemeral.publicKey),
      fromBase64Url(body.signature),
    );
    if (!signedByTtp) {
      throw new Error('The TTP key exchange response is not signed by the TTP.');
    }

    const ttpKey = deriveTtpKey(ephemeral.privateKey, body.publicKey, ephemeral.publicKey, body.publicKey);
    if (body.kid !== ttpKey.kid) {
      throw new Error('The TTP derived a different K_ttp key id.');
    }
    this.logger.info(`K_ttp ${ ttpKey.kid } established with ${ this.ttpDid }.`);
    return ttpKey;
  }

  private async signWithDidKey(data: Buffer): Promise<Buffer> {
    return signWithDid(this.agent, this.did, data);
  }

  private async verifyDidSignature(did: string, data: Buffer, signature: Buffer): Promise<boolean> {
    return verifyDidSignature(this.agent, did, data, signature);
  }

  /**
   * sig(C, sk_V), issued as a credential whose subject is the app: the NRO of a read, or the NRR of a write.
   */
  private async issueCommitmentCredential(didA: string, commitment: string, type: string): Promise<unknown> {
    return issueCommitmentCredential(this.agent, {
      issuerDid: this.did,
      verificationMethodId: this.verificationMethodId,
      subjectId: didA,
      commitment,
      type,
      contextUrl: NON_REPUDIATION_CONTEXT_URL,
    });
  }

  /**
   * Verifies a credential signed by the app on a commitment (NRR of a read, NRO of a write) and extracts
   * the commitment C it signs (credentialSubject.signedHash).
   */
  private async verifyCommitmentCredential(signed: unknown): Promise<VerifiedCommitmentCredential> {
    return verifyCommitmentCredential(this.agent, signed);
  }

  // Stores a verified credential signed by the app on a commitment: the NRR of a read, or the NRO of a write.
  private async storeEvidence(verified: VerifiedCommitmentCredential, requestedResource: string): Promise<void> {
    await this.jwsGraphService.storeVerifiedJws({
      messageHash: verified.commitment,
      requestedResource,
      requesterDid: verified.issuer,
      signedResource: verified.credential,
      signedResourceType: 'vc',
      signerId: verified.signerId,
      verifiedAt: new Date().toISOString(),
    });
  }
}
