import { getLoggerFor } from 'global-logger-factory';
import type { Credentials } from './Credentials';


/**
 * Simple Credentials extractor that can extract User, App and Issuer from body of HTTP request.
 */
export class VcExtractor {
  protected readonly logger = getLoggerFor(this);

  public constructor() {

  }

  public async getCredentials(body: NodeJS.Dict<any>): Promise<Credentials>{
    const credentials: Credentials = {};
    if (typeof body.agent === 'string') {
      credentials.agent = { webId: body.agent };
    }
    if (typeof body.client === 'string') {
      credentials.client = { clientId: body.client };
    }
    if (typeof body.issuer === 'string') {
      credentials.issuer = { url: body.issuer };
    }
    return credentials;
  }
}
