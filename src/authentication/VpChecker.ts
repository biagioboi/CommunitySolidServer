import type { W3cCredentialSubject, W3cJsonLdVerifiableCredential } from '@credo-ts/core';
import {
  JsonTransformer,
  parseDid,
  W3cJsonLdVerifiablePresentation,
  W3cWrappedVerifiablePresentation,
} from '@credo-ts/core';
import { decodeJWT } from 'did-jwt';
import { verifyCredential, verifyPresentation } from 'did-jwt-vc';
import { Resolver } from 'did-resolver';
import { getResolver } from 'web-did-resolver';
import { getLoggerFor } from 'global-logger-factory';
import type { HttpRequest } from '../server/HttpRequest';
import { BadRequestHttpError } from '../util/errors/BadRequestHttpError';
import type { Credentials } from './Credentials';
import { CredentialsExtractor } from './CredentialsExtractor';
import { getServerAgent } from '../init/VeraAgent';

/** The access request the user signed in the presentation (requestACP, an ACP context). */
interface AcpPolicy {
  target?: string;
  agent?: string;
  client?: string;
  issuer?: string;
  owner?: string;
}

export class VpChecker extends CredentialsExtractor {
  protected readonly logger = getLoggerFor(this);

  public constructor() {
    super();
  }

  public async canHandle({ headers }: HttpRequest): Promise<void> {
    if (headers.vp === undefined) {
      throw new BadRequestHttpError('No VP header specified.');
    }
  }

  public async handle(request: HttpRequest): Promise<Credentials> {
    try {
      // Const { webid: webId, client_id: clientId, iss: issuer } = await this.verify(request);
      /* The VC should contains the clientID, like if it is the termsAndConditions */
      const resp = await this.verifyNew(request);
      this.logger.info(`Verified credentials via VP. Agent: ${resp.agent?.webId
      }, client ID: ${resp.client?.clientId}, issuer: ${resp.issuer?.url}`);

      return resp;
    } catch (error: unknown) {
      const message = `Error verifying WebID via VP: ${(error as Error).message}`;
      this.logger.warn(message);
      throw new BadRequestHttpError(message, { cause: error });
    }
  }

  public async extractNonceAndDomain(request: HttpRequest): Promise<any> {
    const VP = request.headers.vp?.toString();
    if (VP) {
      try {
        const payload = decodeJWT(VP).payload;
        const nonce = payload.nonce;
        const domain = payload.domain;
        return { nonce, domain };
      } catch {
        throw new Error('Cannot decode VP JWT.');
      }
    }
  }

  public async extractNonceAndDomainFromNew(presentation: any): Promise<any> {
    let challenge = '';
    let domain = '';
    challenge = presentation.proof.challenge;
    domain = presentation.requestACP.target;
    this.logger.info(challenge);
    this.logger.info(domain);
    return { challenge, domain };
  }

  // Verify the vp - should be received as a jwt contained within the header
  // If valid, extract the issuer and user and return as credentials. Else throw error
  public async verify(request: HttpRequest) {
    this.logger.info('Verifying VP...');
    const vpJwt: any = request.headers.vp;
    const resolver = new Resolver(getResolver());
    // Check expiry date of VP
    const now = Math.ceil(Date.now() / 1000);
    const VpPayload = decodeJWT(vpJwt).payload;
    if (VpPayload.exp !== undefined && VpPayload.exp < now) {
      this.logger.warn(`VP expired. Time now: ${now}, Expiry Date: ${VpPayload.exp}`);
      throw new Error(`VP has expired.`);
    }

    const verifiedVP = await verifyPresentation(vpJwt, resolver);
    // Check VP is valid
    const validVP = verifiedVP.verified;
    this.logger.info(`Verified? : ${validVP}`);
    console.log(verifiedVP.payload);

    this.logger.info('Verifying VC...');
    // Extract the VC from the JWT VP payload and check it is valid
    const vcJwt = verifiedVP.payload.vp.verifiableCredential[0];
    const verifiedVC = await verifyCredential(vcJwt, resolver);
    const validVC = verifiedVC.verified;
    this.logger.info(`Verified? : ${validVC}`);
    console.log(verifiedVC.payload);

    let clientId: any;
    if (VpPayload.appName) {
      clientId = VpPayload.appName;
    }
    // The agent is the subject of the VC
    const webid: any = verifiedVC.payload.sub;
    // The issuer is the issuer of the VC
    const iss: any = verifiedVC.payload.iss;
    return { webid, client_id: clientId, iss };
  }

  /**
   * The DID of the app that signed the wrapper: the controller of the verification method of every proof
   * (whose key the wrapper signature was verified with). All proofs must be from the same DID.
   */
  private getWrapperSigner(wrappedVP: W3cWrappedVerifiablePresentation): string {
    const proofs = Array.isArray(wrappedVP.proof) ? wrappedVP.proof : [ wrappedVP.proof ];
    const signers = new Set(proofs.map((proof): string => parseDid(proof.verificationMethod).did));
    if (signers.size !== 1) {
      throw new Error('The wrapper must be signed by exactly one app.');
    }
    return [ ...signers ][0];
  }

  public async verifyNew(request: HttpRequest): Promise<Credentials> {
    // The server's agent (created and initialized by the AgentInitializer).
    const agent = await getServerAgent();
    const z: any = JSON.parse(request.headers.vp as string ?? '{}');
    let presentationParsed: W3cJsonLdVerifiablePresentation | undefined;
    // DID of the app that signed the wrapper, if the VP was presented by an app.
    let appDid: string | undefined;
    if (z.wrappedVP !== undefined) {
      /* It is a wrapper, check both the signature of the user and the signature of the app */
      const wrappedVP = JsonTransformer.fromJSON(z, W3cWrappedVerifiablePresentation);
      const tempProof: any = wrappedVP.proof;
      const check = await agent.w3cCredentials.verifyWrappedPresentation({
        wrappedPresentation: wrappedVP,
        challenge: tempProof.challenge!,
        domain: tempProof.domain!,
      });
      if (check.isValid) {
        this.logger.info("The signature applied by the App is valid, unwrapping the VP...")
        // The holder's presentation, signed by the app verbatim (a JSON literal in the wrapper).
        presentationParsed = JsonTransformer.fromJSON(wrappedVP.wrappedVP, W3cJsonLdVerifiablePresentation);
        appDid = this.getWrapperSigner(wrappedVP);
      }
    } else {
      presentationParsed = JsonTransformer.fromJSON(z, W3cJsonLdVerifiablePresentation);
    }
    if (presentationParsed === undefined) {
      throw new Error('There is a problem with the wrapper signature');
    }
    const vc = presentationParsed.verifiableCredential as W3cJsonLdVerifiableCredential[];
    /* It is possible to have multiple VCs in a single VPR, (intesto come tante vc non solo tanti attributi) */
    const credSubject = vc[0].credentialSubject as W3cCredentialSubject;
    const holderDid = credSubject.id!;
    const issuerDid = vc[0].issuer as string;
    const associatedProof = (Array.isArray(presentationParsed.proof) ?
      presentationParsed.proof[0] :
      presentationParsed.proof) as { challenge?: string; domain?: string };
    /* We do not check the challenge and domain field here, since they are checked with another function */
    const check = await agent.w3cCredentials.verifyPresentation({
      presentation: presentationParsed,
      challenge: associatedProof.challenge!,
      domain: associatedProof.domain!,
    });
    const objPresParsed = JSON.parse(JSON.stringify(presentationParsed));
    const receivedAcp = objPresParsed.requestACP as AcpPolicy;
    if (check.isValid) {
      this.logger.info("The signature applied by the User and the Credentials are valid, generating the resource encrypted...")
      const credentials: Credentials = { agent: { webId: holderDid }, issuer: { url: issuerDid }};
      if (receivedAcp?.client) {
        // The client the user names in the signed requestACP must be the app that signed the wrapper:
        // otherwise any app with a valid DID could present the VP on behalf of another one.
        if (appDid === undefined) {
          throw new Error(`The VP names the client ${receivedAcp.client} but is not signed by an app.`);
        }
        if (appDid !== receivedAcp.client) {
          throw new Error(`The VP is signed by ${appDid}, not by the client ${receivedAcp.client} it names.`);
        }
        credentials.client = { clientId: receivedAcp.client };
      }
      return credentials;
    }
    throw new Error(`Signature not valid. Error = ${check.error}`);
  }
}
