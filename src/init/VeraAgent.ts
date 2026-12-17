// Credo 0.7 agent of the VERA server (VERA fork of @credo-ts/core and @credo-ts/didcomm): DIDComm with
// DIF Presentation Exchange, JSON-LD credentials, an Askar store and the KMS. Mirrors lib/vera-agent.js of
// the demo services.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { AskarModule, transformPrivateKeyToPrivateJwk } from '@credo-ts/askar';
import {
  Agent,
  ClaimFormat,
  ConsoleLogger,
  DidsModule,
  JsonTransformer,
  KeyDidResolver,
  Kms,
  LogLevel,
  PeerDidResolver,
  TypedArrayEncoder,
  W3cCredential,
  W3cCredentialsModule,
  W3cJsonLdVerifiableCredential,
  WebDidResolver,
  defaultDocumentLoader,
  getPublicJwkFromVerificationMethod,
  parseDid,
} from '@credo-ts/core';
import {
  DidCommAutoAcceptCredential,
  DidCommAutoAcceptProof,
  DidCommCredentialV2Protocol,
  DidCommDifPresentationExchangeProofFormatService,
  DidCommHttpOutboundTransport,
  DidCommJsonLdCredentialFormatService,
  DidCommModule,
  DidCommProofV2Protocol,
} from '@credo-ts/didcomm';
import { agentDependencies, DidCommHttpInboundTransport } from '@credo-ts/node';
import { askarNodeJS } from '@openwallet-foundation/askar-nodejs';

export const SIGNATURE_PROOF_TYPE = 'Ed25519Signature2018';

// JSON-LD contexts the VERA exchanges use, served locally from templates/vera-contexts.
const VERA_CONTEXT_FILES: Record<string, string> = {
  'https://privateclinic.solidcommunity.net/public/NonRepudiationContext.jsonld': 'NonRepudiationContext.jsonld',
  'https://secureapp.solidcommunity.net/public/NonRepudiationContext.jsonld': 'NonRepudiationContext.jsonld',
  'https://bboi.solidcommunity.net/public/schemas/2024/presexchange.jsonld': 'presexchange.jsonld',
  'https://bboi.solidcommunity.net/public/schemas/2024/protocol.jsonld': 'protocol.jsonld',
  'https://bboi.solidcommunity.net/public/schemas/2024/wrappedvp.jsonld': 'wrappedvp.jsonld',
  'https://bboi.solidcommunity.net/public/schemas/2024/wrappedvpr.jsonld': 'wrappedvpr.jsonld',
  'https://www.w3.org/2018/credentials/examples/v1': 'credentials-examples-v1.jsonld',
};

function loadVeraContexts(directory = join(__dirname, '..', '..', 'templates', 'vera-contexts')):
Record<string, Record<string, unknown>> {
  const contexts: Record<string, Record<string, unknown>> = {};
  for (const [ url, file ] of Object.entries(VERA_CONTEXT_FILES)) {
    const filePath = join(directory, file);
    if (existsSync(filePath)) {
      contexts[url] = JSON.parse(readFileSync(filePath, 'utf8'));
    }
  }
  return contexts;
}

export interface VeraAgentOptions {
  store: { id: string; key: string };
  endpoints: string[];
  inboundPort?: number;
  logLevel?: LogLevel;
}

// eslint-disable-next-line ts/explicit-function-return-type
export function createVeraAgent({ store, endpoints, inboundPort, logLevel = LogLevel.Info }: VeraAgentOptions) {
  const contexts = loadVeraContexts();
  return new Agent({
    // The DIDComm label is set per invitation (createInvitation / receiveInvitation).
    config: { logger: new ConsoleLogger(logLevel) },
    dependencies: agentDependencies,
    modules: {
      didcomm: new DidCommModule({
        endpoints,
        transports: {
          inbound: inboundPort ? [ new DidCommHttpInboundTransport({ port: inboundPort }) ] : [],
          outbound: [ new DidCommHttpOutboundTransport() ],
        },
        connections: { autoAcceptConnections: true },
        credentials: {
          autoAcceptCredentials: DidCommAutoAcceptCredential.Never,
          credentialProtocols: [
            new DidCommCredentialV2Protocol({ credentialFormats: [ new DidCommJsonLdCredentialFormatService() ]}),
          ],
        },
        proofs: {
          autoAcceptProofs: DidCommAutoAcceptProof.ContentApproved,
          proofProtocols: [
            new DidCommProofV2Protocol({ proofFormats: [ new DidCommDifPresentationExchangeProofFormatService() ]}),
          ],
        },
      }),
      dids: new DidsModule({ resolvers: [ new WebDidResolver(), new KeyDidResolver(), new PeerDidResolver() ]}),
      w3cCredentials: new W3cCredentialsModule({
        documentLoader: (agentContext): ReturnType<typeof defaultDocumentLoader> =>
          defaultDocumentLoader(agentContext, contexts),
      }),
      askar: new AskarModule({ askar: askarNodeJS, store }),
    },
  });
}

export type VeraAgent = ReturnType<typeof createVeraAgent>;

/**
 * Imports the Ed25519 key of a did:web (from its 32-byte seed) into the KMS, and the DID with its document
 * resolved from the web. Idempotent.
 */
export async function importDidWeb(agent: VeraAgent, did: string, seed: string):
Promise<{ verificationMethodId: string; kmsKeyId: string }> {
  const { privateJwk } = transformPrivateKeyToPrivateJwk({
    type: { kty: 'OKP', crv: 'Ed25519' },
    privateKey: TypedArrayEncoder.fromUtf8String(seed),
  });

  let kmsKeyId: string;
  try {
    ({ keyId: kmsKeyId } = await agent.kms.importKey({ privateJwk }));
  } catch (error: unknown) {
    // Already imported: the key id is derived from the public key.
    kmsKeyId = Kms.PublicJwk.fromPublicJwk(Kms.publicJwkFromPrivateJwk(privateJwk) as Parameters<typeof Kms.PublicJwk.fromPublicJwk>[0]).legacyKeyId;
    if (!await agent.kms.getPublicKey({ keyId: kmsKeyId }).catch((): undefined => undefined)) {
      throw error;
    }
  }

  const { didDocument } = await agent.dids.resolve(did, { useCache: false });
  const verificationMethod = didDocument?.verificationMethod?.[0];
  if (!didDocument || !verificationMethod) {
    throw new Error(`Unable to resolve a verification method of ${did}`);
  }
  await agent.dids.import({
    did,
    didDocument,
    overwrite: true,
    keys: [{ didDocumentRelativeKeyId: `#${verificationMethod.id.split('#')[1]}`, kmsKeyId }],
  });
  return { verificationMethodId: verificationMethod.id, kmsKeyId };
}

/** Signs bytes with the KMS key of one of our DIDs. */
export async function signWithDid(agent: VeraAgent, did: string, data: Uint8Array): Promise<Buffer> {
  const { keys } = await agent.dids.resolveCreatedDidDocumentWithKeys(did);
  const kmsKeyId = keys?.[0]?.kmsKeyId;
  if (!kmsKeyId) {
    throw new Error(`No key of ${did} in the KMS`);
  }
  const { signature } = await agent.kms.sign({ keyId: kmsKeyId, algorithm: 'EdDSA', data: Uint8Array.from(data) });
  return Buffer.from(signature);
}

/** Verifies a signature with the first verification method of a (resolved) DID. */
export async function verifyDidSignature(agent: VeraAgent, did: string, data: Uint8Array, signature: Uint8Array):
Promise<boolean> {
  const didDocument = await agent.dids.resolveDidDocument(did);
  const verificationMethod = didDocument.verificationMethod?.[0];
  if (!verificationMethod) {
    throw new Error(`No verification method found for ${did}.`);
  }
  const publicJwk = getPublicJwkFromVerificationMethod(verificationMethod);
  const { verified } = await agent.kms.verify({
    key: { publicJwk: publicJwk.toJson() },
    algorithm: 'EdDSA',
    data: Uint8Array.from(data),
    signature: Uint8Array.from(signature),
  });
  return verified;
}

/**
 * Tags of the NRR of a read (ProVerif model of 10 December): NRR_1 is given to the server (m13); NRR_2 to the
 * TTP when the App goes there before sending any NRR to the server, NRR_3 when it goes there after having
 * sent NRR_1. NRR_2 and NRR_3 also carry the DID of the TTP: NRR_i = sig((NRR_tag_i, DID_T, C), sk_A).
 */
export const NRR_TAG = {
  CSS: 'NRR_1',
  TTP_BEFORE_CSS: 'NRR_2',
  TTP_AFTER_CSS: 'NRR_3',
} as const;

export interface CommitmentCredentialOptions {
  issuerDid: string;
  verificationMethodId: string;
  subjectId: string;
  commitment: string;
  type: string;
  contextUrl: string;
  nrrTag?: string;
  trustedThirdParty?: string;
}

/** Issues sig(C, sk) as a JSON-LD credential (NRO / NRR): the subject is the other party, signedHash is C. */
export async function issueCommitmentCredential(agent: VeraAgent, options: CommitmentCredentialOptions):
Promise<Record<string, unknown>> {
  const credential = JsonTransformer.fromJSON({
    '@context': [ 'https://www.w3.org/2018/credentials/v1', options.contextUrl ],
    id: `urn:uuid:${randomUUID()}`,
    type: [ 'VerifiableCredential', options.type ],
    issuer: options.issuerDid,
    issuanceDate: new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z'),
    credentialSubject: {
      id: options.subjectId,
      signedHash: options.commitment,
      ...options.nrrTag === undefined ? {} : { nrrTag: options.nrrTag },
      ...options.trustedThirdParty === undefined ? {} : { trustedThirdParty: options.trustedThirdParty },
    },
  }, W3cCredential);

  const signed = await agent.w3cCredentials.signCredential({
    format: ClaimFormat.LdpVc,
    credential,
    proofType: SIGNATURE_PROOF_TYPE,
    verificationMethod: options.verificationMethodId,
  });
  return (signed as W3cJsonLdVerifiableCredential).toJson() as Record<string, unknown>;
}

export interface VerifiedCommitmentCredential {
  commitment: string;
  issuer: string;
  signerId: string;
  /** Tag of an NRR of a read (NRR_1, NRR_2, NRR_3), undefined for the other credentials. */
  nrrTag?: string;
  /** DID of the TTP an NRR_2 / NRR_3 was given to. */
  trustedThirdParty?: string;
  credential: Record<string, unknown>;
}

/** Verifies an NRO / NRR credential and returns its issuer, signer and the commitment C it signs. */
export async function verifyCommitmentCredential(agent: VeraAgent, signed: unknown):
Promise<VerifiedCommitmentCredential> {
  const json = typeof signed === 'string' ? JSON.parse(signed) : signed;
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    throw new Error('Expected a verifiable credential.');
  }
  const credential = json as Record<string, any>;
  const result = await agent.w3cCredentials.verifyCredential({
    credential: JsonTransformer.fromJSON(credential, W3cJsonLdVerifiableCredential),
  });
  if (!result.isValid) {
    throw new Error(result.error?.message ?? 'The credential could not be verified.');
  }

  const issuer = typeof credential.issuer === 'string' ? credential.issuer : credential.issuer?.id;
  const proof = Array.isArray(credential.proof) ? credential.proof[0] : credential.proof;
  const subject = Array.isArray(credential.credentialSubject) ?
    credential.credentialSubject[0] :
    credential.credentialSubject;
  const commitment = subject?.signedHash;
  if (typeof issuer !== 'string' || typeof proof?.verificationMethod !== 'string' || typeof commitment !== 'string') {
    throw new Error('The credential does not carry an issuer, a proof and a signed commitment.');
  }
  if (parseDid(proof.verificationMethod).did !== issuer) {
    throw new Error('The credential is not signed with a key of its issuer.');
  }
  const nrrTag = typeof subject?.nrrTag === 'string' ? subject.nrrTag as string : undefined;
  const trustedThirdParty = typeof subject?.trustedThirdParty === 'string' ?
    subject.trustedThirdParty as string :
    undefined;
  return { issuer, signerId: proof.verificationMethod, commitment, nrrTag, trustedThirdParty, credential };
}

// The server's agent, shared by the components that need it (AgentInitializer creates it, VpChecker reuses it).
let sharedAgent: Promise<VeraAgent> | undefined;
let resolveSharedAgent: ((agent: VeraAgent) => void) | undefined;

/** Resolves once the server agent has been initialized. */
export async function getServerAgent(): Promise<VeraAgent> {
  if (!sharedAgent) {
    sharedAgent = new Promise<VeraAgent>((resolve): void => {
      resolveSharedAgent = resolve;
    });
  }
  return sharedAgent;
}

/** Publishes the initialized server agent to {@link getServerAgent}. */
export function setServerAgent(agent: VeraAgent): void {
  if (!sharedAgent) {
    sharedAgent = Promise.resolve(agent);
    return;
  }
  resolveSharedAgent?.(agent);
}
