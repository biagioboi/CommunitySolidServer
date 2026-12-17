import {PERMISSIONS} from '@solidlab/policy-engine';
import {
    JsonTransformer,
    W3cJsonLdVerifiablePresentation,
    W3cWrappedVerifiablePresentation
} from '@credo-ts/core';
import type {Credentials} from '../authentication/Credentials';
import type {VcExtractor} from '../authentication/VcExtractor';
import type {VpChecker} from '../authentication/VpChecker';
import type {Authorizer} from '../authorization/Authorizer';
import type {NonRepudiationPolicyEngine} from '../authorization/NonRepudiationPolicyEngine';
import type {PermissionReader} from '../authorization/PermissionReader';
import type {ModesExtractor} from '../authorization/permissions/ModesExtractor';
import type {Operation} from '../http/Operation';
import {BasicRepresentation} from '../http/representation/BasicRepresentation';
import {RepresentationMetadata} from '../http/representation/RepresentationMetadata';
import {ResponseDescription} from '../http/output/response/ResponseDescription';
import {AgentInitializer} from '../init/AgentInitializer';
import { getLoggerFor } from 'global-logger-factory';
import {ForbiddenHttpError} from '../util/errors/ForbiddenHttpError';
import {guardedStreamFrom, readableToString} from '../util/StreamUtil';
import {toLiteral} from '../util/TermUtil';
import {HTTP, NR_PERMISSIONS, SOLID_HTTP, XSD} from '../util/Vocabularies';
import type {HttpRequest} from './HttpRequest';
import type {OperationHttpHandlerInput} from './OperationHttpHandler';
import {OperationHttpHandler} from './OperationHttpHandler';

export interface VcAuthorizingHttpHandlerArgs {
    /**
     * Extracts the Credentials from the body of the initial request of VC-based protocol.
     */
    credentialsExtractor: VcExtractor;

    /**
     * Verifies the Verifiable Presentation message and extracts valid Credentials from it.
     */
    vpChecker: VpChecker;

    /**
     * Extracts the required modes from the generated Operation.
     */
    modesExtractor: ModesExtractor;
    /**
     * Reads the permissions available for the Operation.
     */
    permissionReader: PermissionReader;
    /**
     * Verifies if the requested operation is allowed.
     */
    authorizer: Authorizer;
    /**
     * Handler to call if the operation is authorized.
     */
    operationHandler: OperationHttpHandler;
    /**
     * Used to build the encrypted, non-repudiable release when only acl:NRRead is granted.
     * Optional: when absent (e.g. AgentInitializer's own internal operationHandler, to avoid a
     * circular Component.js dependency), the handler falls back to serving the resource directly.
     */
    agentInitializer?: AgentInitializer;
    /**
     * The engine adding the non-repudiable modes, used to find out whether a resource has an acl:NRRead policy
     * at all, so that a plain request to it is challenged with the DID flow.
     */
    policyEngine?: NonRepudiationPolicyEngine;
}

/**
 * Handles all the necessary steps for an authorization.
 * Errors if authorization fails, otherwise passes the parameter to the operationHandler handler.
 * The following steps are executed:
 *  - Extracting credentials from the request.
 *  - Extracting the required permissions.
 *  - Reading the allowed permissions for the credentials.
 *  - Validating if this operation is allowed.
 */
export class VcAuthorizingHttpHandler extends OperationHttpHandler {
    private readonly logger = getLoggerFor(this);

    private readonly credentialsExtractor: VcExtractor;
    private readonly vpChecker: VpChecker;
    private readonly modesExtractor: ModesExtractor;
    private readonly permissionReader: PermissionReader;
    private readonly authorizer: Authorizer;
    private readonly operationHandler: OperationHttpHandler;
    private readonly agentInitializer?: AgentInitializer;
    private readonly policyEngine?: NonRepudiationPolicyEngine;

    public constructor(args: VcAuthorizingHttpHandlerArgs) {
        super();
        this.credentialsExtractor = args.credentialsExtractor;
        this.vpChecker = args.vpChecker;
        this.modesExtractor = args.modesExtractor;
        this.permissionReader = args.permissionReader;
        this.authorizer = args.authorizer;
        this.operationHandler = args.operationHandler;
        this.agentInitializer = args.agentInitializer;
        this.policyEngine = args.policyEngine;
    }

    // Uses the VpChecker component to verify the VP, extracts credentials from a valid VP
    // Checks the extracted credentials against the acr file for the requested resource
    public async handle(input: OperationHttpHandlerInput): Promise<ResponseDescription> {
        const {request, operation} = input;
        /* Just for testing purpose */
        let credentials: Credentials;
        try {
            credentials = await this.vpChecker.handle(request);
        } catch (error: unknown) {
            this.logger.info(`Authorization failed: ${(error as any).message}`);
            throw error;
        }

        this.logger.info(`Extracted credentials: ${JSON.stringify(credentials)}`);

        const requestedModes = await this.modesExtractor.handleSafe(operation);
        this.logger.info(`Retrieved required modes: ${
            [...requestedModes.entrySets()].map(([id, set]): string => `{ ${id.path}: ${[...set]} }`)
        }`);

        const availablePermissions = await this.permissionReader.handleSafe({credentials, requestedModes});
        this.logger.info(`Available permissions are ${
            [...availablePermissions.entries()].map(([id, map]): string => `{ ${id.path}: ${JSON.stringify(map)} }`)
        }`);

        try {
            await this.authorizer.handleSafe({credentials, requestedModes, availablePermissions});
        } catch (error: unknown) {
            this.logger.info(`Authorization failed: ${(error as any).message}`);
            throw error;
        }
        this.logger.info(`Authorization succeeded, calling source handler`);

        const permissionSet = availablePermissions.get(operation.target);
        const isRead = operation.method === 'GET' || operation.method === 'HEAD';
        if (this.agentInitializer && isRead && permissionSet?.[PERMISSIONS.Read] !== true &&
            permissionSet?.[NR_PERMISSIONS.NonRepudiableRead] === true) {
            return this.handleNonRepudiableRelease(input, credentials);
        }
        // A write goes through the non-repudiable exchange when only acl:NRWrite is granted (not plain
        // acl:Write/acl:Append), or when the App asks for it (`encryptedresource` header) and a plain write is
        // granted anyway. In both cases the write is applied only at the end of the exchange, and the body
        // (E) is never stored as it is.
        const plainWrite = permissionSet?.[PERMISSIONS.Modify] === true || permissionSet?.[PERMISSIONS.Append] === true;
        const nonRepudiableWriteRequested = input.request.headers.encryptedresource !== undefined;
        if (this.agentInitializer && !isRead &&
            (plainWrite || permissionSet?.[NR_PERMISSIONS.NonRepudiableWrite] === true) &&
            (!plainWrite || nonRepudiableWriteRequested)) {
            return this.handleNonRepudiableWrite(input, credentials);
        }

        return this.operationHandler.handleSafe(input);
    }

    // Only acl:NRRead is granted (not plain acl:Read): instead of serving the resource directly,
    // encrypt it under a fresh K_R, wrap K_R for the TTP, and return E as the body and Y, h, h_K and the
    // NRO on the commitment C as the `encryptedresource` header, as in the write (E grows with the
    // resource, and HTTP clients cap the size of the headers). The App must complete a follow-up release
    // (via the CSS or via the TTP) to obtain K_R - see VcDidCommHttpHandler.handleReleaseRequest.
    private async handleNonRepudiableRelease(input: OperationHttpHandlerInput, credentials: Credentials):
    Promise<ResponseDescription> {
        if (credentials.client === undefined || credentials.agent === undefined) {
            throw new Error('A non-repudiable release requires both the app (client) and the user (agent) DIDs.');
        }
        // n_c and URI are taken from the presented VP, i.e. exactly the values the app saw in the VPR.
        const {challenge, domain} = await this.extractNonceAndDomainFromNew(input.request);
        const plainResponse = await this.operationHandler.handleSafe(input);
        const plaintext = await readableToString(plainResponse.data!);
        const release = await this.agentInitializer!.buildNonRepudiableRelease({
            didA: credentials.client.clientId,
            didU: credentials.agent.webId,
            uri: domain,
            nc: challenge,
        }, plaintext);

        const {E, ...header} = release;
        const metadata = new RepresentationMetadata('text/plain');
        metadata.add(HTTP.terms.statusCodeNumber, toLiteral(200, XSD.terms.integer));
        metadata.add(SOLID_HTTP.terms.encryptedResource, JSON.stringify(header));
        return new ResponseDescription(200, metadata, guardedStreamFrom(E));
    }

    // Only acl:NRWrite is granted (paper Section 2.3.3, w1/w2): the body carries E, and the
    // `encryptedresource` header carries Y_w, h, h_K, the NRO of the App on C_w and the content type.
    // The server checks the NRO and answers 202 with its NRR in the `signedresource` header; the write
    // is applied only once K_W is released by the App (`keyfordecrypt`) or by the TTP.
    private async handleNonRepudiableWrite(input: OperationHttpHandlerInput, credentials: Credentials):
    Promise<ResponseDescription> {
        if (credentials.client === undefined || credentials.agent === undefined) {
            throw new Error('A non-repudiable write requires both the app (client) and the user (agent) DIDs.');
        }
        const {operation} = input;
        if (operation.method !== 'PUT' && operation.method !== 'POST') {
            throw new ForbiddenHttpError(`A non-repudiable write supports only PUT and POST, not ${operation.method}.`);
        }
        const header = input.request.headers.encryptedresource;
        if (typeof header !== 'string') {
            throw new ForbiddenHttpError('Only a non-repudiable write is granted: the encryptedresource header is required.');
        }
        const submission = JSON.parse(header);
        const contentType = typeof submission.contentType === 'string' ? submission.contentType : 'text/plain';
        const {challenge, domain} = await this.extractNonceAndDomainFromNew(input.request);
        const E = (await readableToString(operation.body.data)).trim();

        // Replays the original operation, with the decrypted resource as its body.
        const apply = async (resource: string): Promise<ResponseDescription> =>
            this.operationHandler.handleSafe({
                ...input,
                operation: {...operation, body: new BasicRepresentation(resource, contentType)},
            });
        const {nrr} = await this.agentInitializer!.acceptNonRepudiableWrite({
            didA: credentials.client.clientId,
            didU: credentials.agent.webId,
            uri: domain,
            nc: challenge,
        }, E, submission, apply);

        const metadata = new RepresentationMetadata();
        metadata.add(HTTP.terms.statusCodeNumber, toLiteral(202, XSD.terms.integer));
        metadata.add(SOLID_HTTP.terms.signedResource, JSON.stringify(nrr));
        return new ResponseDescription(202, metadata);
    }

    // Check acr has appropriate combo for user, app, issuer
    // Uses VcExtractor and just takes these values from body of initial request
    public async checkAcr(operation: Operation, body: NodeJS.Dict<any>): Promise<boolean> {
        const credentials: Credentials = await this.credentialsExtractor.getCredentials(body);
        this.logger.info(`Extracted credentials: ${JSON.stringify(credentials)}`);
        console.log("Testing operation:", operation);
        const requestedModes = await this.modesExtractor.handleSafe(operation);
        
        this.logger.info(`Retrieved required modes: ${
            [...requestedModes.entrySets()].map(([id, set]): string => `{ ${id.path}: ${[...set]} }`)
        }`);

        const availablePermissions = await this.permissionReader.handleSafe({credentials, requestedModes});
        this.logger.info(`Available permissions are ${
            [...availablePermissions.entries()].map(([id, map]): string => `{ ${id.path}: ${JSON.stringify(map)} }`)
        }`);

        // Return true if any permissions are available to this combination of user/app/issuer as this means there is a match
        const granting = [ PERMISSIONS.Read, PERMISSIONS.Modify, PERMISSIONS.Append,
            NR_PERMISSIONS.NonRepudiableRead, NR_PERMISSIONS.NonRepudiableWrite ];
        return [...availablePermissions.values()].some(value => granting.some(permission => value[permission] === true));
    }

    public async extractNonceAndDomain(request: HttpRequest): Promise<any> {
        let nonceAndDomain = {};
        try {
            nonceAndDomain = await this.vpChecker.extractNonceAndDomain(request);
        } catch (error) {
            throw error;
        }
        return nonceAndDomain;
    }

    public async extractNonceAndDomainFromNew(request: HttpRequest): Promise<any> {
        const z: any = JSON.parse(request.headers.vp as string ?? '{}');
        let presentationParsedLocal: W3cJsonLdVerifiablePresentation | undefined;
        if (z.wrappedVP !== undefined) {
            /* It is a wrapper, check both the signature of the user and the signature of the app */
            const wrappedVP = JsonTransformer.fromJSON(z, W3cWrappedVerifiablePresentation);
            presentationParsedLocal = wrappedVP.wrappedVP as W3cJsonLdVerifiablePresentation;
        } else {
            presentationParsedLocal = JsonTransformer.fromJSON(z, W3cJsonLdVerifiablePresentation);
        }
        let nonceAndDomain = {};
        nonceAndDomain = await this.vpChecker.extractNonceAndDomainFromNew(presentationParsedLocal);

        return nonceAndDomain;
    }

    public async getCredentials(body: NodeJS.Dict<any>): Promise<Credentials> {
        return this.credentialsExtractor.getCredentials(body);
    }

    // Checks whether the target resource of the operation only grants public read access
    // through the non-repudiable read mode (acl:NRRead), meaning a normal, unauthenticated
    // request should be challenged with the DID flow instead of a plain 401/403.
    // An acl:NRRead policy is almost always scoped to specific agent/issuer/client matchers, which
    // anonymous credentials never satisfy, so the policy engine is asked whether the resource has
    // such a policy at all, regardless of who is asking.
    public async requiresNonRepudiableRead(operation: Operation): Promise<boolean> {
        const {target} = operation;
        const requestedModes = await this.modesExtractor.handleSafe(operation);
        const availablePermissions = await this.permissionReader.handleSafe({credentials: {}, requestedModes});
        const anonymousPermissions = availablePermissions.get(target);

        // Anonymous already has plain read - no need for a DID challenge.
        if (anonymousPermissions?.[PERMISSIONS.Read] === true) {
            return false;
        }
        if (this.policyEngine) {
            return this.policyEngine.hasNonRepudiableReadPolicy(target.path);
        }
        return anonymousPermissions?.[NR_PERMISSIONS.NonRepudiableRead] === true;
    }
}
