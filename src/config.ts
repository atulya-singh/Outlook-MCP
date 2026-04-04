import dotenv from 'dotenv';
dotenv.config();

function requireEnv(name: string): string {
  const val = process.env[name];
  if (!val) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return val;
}

const redirectPort = parseInt(process.env.REDIRECT_PORT ?? '3333', 10);

export const config = {
  clientId: requireEnv('AZURE_CLIENT_ID'),
  tenantId: requireEnv('AZURE_TENANT_ID'),
  redirectPort,
  redirectUri: `http://localhost:${redirectPort}/callback`,
  scopes: ['Mail.Send', 'Mail.ReadBasic', 'offline_access'],
  graphBaseUrl: 'https://graph.microsoft.com/v1.0',
  get authorizeUrl(): string {
    return `https://login.microsoftonline.com/${this.tenantId}/oauth2/v2.0/authorize`;
  },
  get tokenUrl(): string {
    return `https://login.microsoftonline.com/${this.tenantId}/oauth2/v2.0/token`;
  },
} as const;
