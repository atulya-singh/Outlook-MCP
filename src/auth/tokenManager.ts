import keytar from 'keytar';
import { config } from '../config';

const KEYCHAIN_SERVICE = 'outlook-mcp';
const KEYCHAIN_ACCOUNT = 'tokens';

export interface TokenSet {
  accessToken: string;
  refreshToken: string;
  /** Unix timestamp in milliseconds when the access token expires */
  expiresAt: number;
  tokenType: string;
}

export async function storeTokens(tokens: TokenSet): Promise<void> {
  await keytar.setPassword(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, JSON.stringify(tokens));
}

export async function loadTokens(): Promise<TokenSet | null> {
  const raw = await keytar.getPassword(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
  if (!raw) return null;
  return JSON.parse(raw) as TokenSet;
}

export async function clearTokens(): Promise<void> {
  await keytar.deletePassword(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
}

export function isExpired(tokens: TokenSet): boolean {
  // Refresh 60 seconds before actual expiry
  return Date.now() >= tokens.expiresAt - 60_000;
}

export async function refreshAccessToken(tokens: TokenSet): Promise<TokenSet> {
  const params = new URLSearchParams({
    client_id: config.clientId,
    grant_type: 'refresh_token',
    refresh_token: tokens.refreshToken,
    scope: config.scopes.join(' '),
  });

  const response = await fetch(config.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });

  if (!response.ok) {
    const body = await response.text();
    throw new Error(`Token refresh failed (${response.status}): ${body}`);
  }

  const data = (await response.json()) as {
    access_token: string;
    refresh_token?: string;
    expires_in: number;
    token_type: string;
  };

  const refreshed: TokenSet = {
    accessToken: data.access_token,
    refreshToken: data.refresh_token ?? tokens.refreshToken,
    expiresAt: Date.now() + data.expires_in * 1000,
    tokenType: data.token_type,
  };

  await storeTokens(refreshed);
  return refreshed;
}

export async function getValidTokens(): Promise<TokenSet> {
  const tokens = await loadTokens();
  if (!tokens) {
    throw new Error('Not authenticated. Run: npm run login');
  }
  if (isExpired(tokens)) {
    return refreshAccessToken(tokens);
  }
  return tokens;
}
