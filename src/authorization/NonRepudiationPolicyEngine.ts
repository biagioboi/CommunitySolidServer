import type {
  AcpRepository,
  Credentials,
  PermissionMap,
  PermissionReport,
  PolicyEngine,
} from '@solidlab/policy-engine';
import { getEffectivePolicies } from '@solidlab/policy-engine';
import { getLoggerFor } from 'global-logger-factory';
import { ACL_NR, NR_PERMISSIONS } from '../util/Vocabularies';

/**
 * A {@link PolicyEngine} that adds the non-repudiable access modes to the permissions of another engine.
 *
 * The policy engine translates only the standard ACL modes (acl:Read, acl:Write, ...) into permissions, so an
 * acl:NRRead or acl:NRWrite granted by an ACR would be dropped. This engine asks the underlying ACL-level engine
 * (the ACP or WAC one) for those two modes directly, and adds them to the result of the standard engine as
 * {@link NR_PERMISSIONS}. Whether a request granted only these permissions is served through the non-repudiable
 * exchange is decided by the VcAuthorizingHttpHandler.
 */
export class NonRepudiationPolicyEngine implements PolicyEngine {
  protected readonly logger = getLoggerFor(this);

  protected readonly source: PolicyEngine;
  protected readonly aclEngine: PolicyEngine;
  protected readonly acpRepository?: AcpRepository;

  /**
   * @param source - The standard engine, translating ACL modes into permissions.
   * @param aclEngine - The ACL-level engine the standard one wraps, which reports any mode allowed by a policy.
   * @param acpRepository - The ACP repository, used to find out whether a resource has an acl:NRRead policy at all.
   */
  public constructor(source: PolicyEngine, aclEngine: PolicyEngine, acpRepository?: AcpRepository) {
    this.source = source;
    this.aclEngine = aclEngine;
    this.acpRepository = acpRepository;
  }

  public async getPermissions(target: string, credentials: Credentials, permissions?: string[]):
  Promise<PermissionMap> {
    const [ base, nonRepudiable ] = await Promise.all([
      this.source.getPermissions(target, credentials, permissions),
      this.getNonRepudiablePermissions(target, credentials),
    ]);
    return { ...base, ...nonRepudiable };
  }

  public async getPermissionsWithReport(target: string, credentials: Credentials, permissions?: string[]):
  Promise<PermissionReport> {
    const [ report, nonRepudiable ] = await Promise.all([
      this.source.getPermissionsWithReport(target, credentials, permissions),
      this.getNonRepudiablePermissions(target, credentials),
    ]);
    return { ...report, permissions: { ...report.permissions, ...nonRepudiable }};
  }

  /**
   * Whether the target has an acl:NRRead policy, regardless of who is asking. Policies granting it are almost
   * always scoped to specific agent/client/issuer matchers, which anonymous credentials never satisfy, so this
   * cannot be answered by {@link getPermissions}. Used to challenge a plain request with the DID flow.
   */
  public async hasNonRepudiableReadPolicy(target: string): Promise<boolean> {
    if (!this.acpRepository) {
      return false;
    }
    for await (const acr of this.acpRepository.getRelevantACRs(target)) {
      for (const policy of getEffectivePolicies(target, acr)) {
        if (policy.allow.has(ACL_NR.NRRead)) {
          return true;
        }
      }
    }
    return false;
  }

  protected async getNonRepudiablePermissions(target: string, credentials: Credentials): Promise<PermissionMap> {
    const modes = await this.aclEngine.getPermissions(target, credentials, [ ACL_NR.NRRead, ACL_NR.NRWrite ]);
    const result: PermissionMap = {};
    if (modes[ACL_NR.NRRead]) {
      result[NR_PERMISSIONS.NonRepudiableRead] = true;
    }
    if (modes[ACL_NR.NRWrite]) {
      result[NR_PERMISSIONS.NonRepudiableWrite] = true;
    }
    return result;
  }
}
