import type { PermissionMap } from '@solidlab/policy-engine';
import { PERMISSIONS } from '@solidlab/policy-engine';
import { getLoggerFor } from 'global-logger-factory';
import type { Credentials } from '../authentication/Credentials';
import { ForbiddenHttpError } from '../util/errors/ForbiddenHttpError';
import { UnauthorizedHttpError } from '../util/errors/UnauthorizedHttpError';
import { NR_PERMISSIONS } from '../util/Vocabularies';
import type { AuthorizerInput } from './Authorizer';
import { Authorizer } from './Authorizer';

// Requested permissions that acl:NRRead (resp. acl:NRWrite) can grant.
const NON_REPUDIABLE_READ_PERMISSIONS = new Set<string>([ PERMISSIONS.Read ]);
const NON_REPUDIABLE_WRITE_PERMISSIONS = new Set<string>([ PERMISSIONS.Modify, PERMISSIONS.Append, PERMISSIONS.Create ]);

/**
 * Authorizer that bases its decision on the output it gets from its PermissionReader.
 * For each permission it checks if the reader allows that for at least one credential type,
 * if yes, authorization is granted.
 * `undefined` values for reader results are interpreted as `false`.
 */
export class PermissionBasedAuthorizer extends Authorizer {
  protected readonly logger = getLoggerFor(this);

  public async handle(input: AuthorizerInput): Promise<void> {
    const { credentials, requestedModes, availablePermissions } = input;

    // Ensure all required modes are within the agent's permissions.
    for (const [ identifier, modes ] of requestedModes.entrySets()) {
      const modeString = [ ...modes ].join(',');
      this.logger.debug(
        `Checking if ${JSON.stringify(credentials)} has ${modeString} permissions for ${identifier.path}`,
      );
      const permissionSet = availablePermissions.get(identifier) ?? {};
      for (const mode of modes) {
        this.requireModePermission(credentials, permissionSet, mode);
      }
      this.logger.debug(`${JSON.stringify(credentials)} has ${modeString} permissions for ${identifier.path}`);
    }
  }

  /**
   * Ensures that at least one of the credentials provides permissions for the given mode.
   * Throws a {@link ForbiddenHttpError} or {@link UnauthorizedHttpError} depending on the credentials
   * if access is not allowed.
   *
   * @param credentials - Credentials that require access.
   * @param permissionMap - PermissionMap describing the available permissions of the credentials.
   * @param mode - Which mode is requested.
   */
  protected requireModePermission(credentials: Credentials, permissionMap: PermissionMap, mode: string): void {
    // acl:NRRead (resp. acl:NRWrite) satisfies the read (resp. write) permissions at this stage: whether the
    // request is then served plainly or through the non-repudiable exchange is decided by
    // VcAuthorizingHttpHandler, which never serves plaintext / applies a write directly for them.
    const granted = permissionMap[mode] ||
      (NON_REPUDIABLE_READ_PERMISSIONS.has(mode) && permissionMap[NR_PERMISSIONS.NonRepudiableRead]) ||
      (NON_REPUDIABLE_WRITE_PERMISSIONS.has(mode) && permissionMap[NR_PERMISSIONS.NonRepudiableWrite]);
    if (!granted) {
      if (this.isAuthenticated(credentials)) {
        this.logger.warn(`Agent ${JSON.stringify(credentials)} has no ${mode} permissions`);
        throw new ForbiddenHttpError();
      } else {
        // Solid, §2.1: "When a client does not provide valid credentials when requesting a resource that requires it,
        // the data pod MUST send a response with a 401 status code (unless 404 is preferred for security reasons)."
        // https://solid.github.io/specification/protocol#http-server
        this.logger.warn(`Unauthenticated agent has no ${mode} permissions`);
        throw new UnauthorizedHttpError();
      }
    }
  }

  /**
   * Checks whether the agent is authenticated (logged in) or not (public/anonymous).
   *
   * @param credentials - Credentials to check.
   */
  protected isAuthenticated(credentials: Credentials): boolean {
    return Object.values(credentials).some((cred): boolean => cred !== undefined);
  }
}
