import { AuthConfig } from './types';

/** Apply a role's credential to the outgoing request headers / URL. */
export function applyAuth(
  auth: AuthConfig,
  headers: Record<string, string>,
  url: URL,
): void {
  switch (auth.type) {
    case 'none':
      return;
    case 'bearer':
      headers['authorization'] = `Bearer ${auth.token}`;
      return;
    case 'apiKey':
      if (auth.in === 'header') headers[auth.name.toLowerCase()] = auth.value;
      else url.searchParams.set(auth.name, auth.value);
      return;
    case 'cookie': {
      const jar = Object.entries(auth.cookies)
        .map(([k, v]) => `${k}=${v}`)
        .join('; ');
      if (jar) headers['cookie'] = jar;
      return;
    }
    case 'basic':
      headers['authorization'] =
        'Basic ' + Buffer.from(`${auth.username}:${auth.password}`, 'utf8').toString('base64');
      return;
  }
}
