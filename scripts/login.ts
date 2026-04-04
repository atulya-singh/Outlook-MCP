/**
 * PKCE OAuth2 login flow for Microsoft Graph API.
 * Opens a browser for UNC SSO, listens for the redirect, exchanges the
 * authorization code for tokens, and stores them in the macOS Keychain.
 *
 * Run: npm run login
 */

import dotenv from 'dotenv';
dotenv.config();

import http from 'http';
import crypto from 'crypto';
import { exec } from 'child_process';
import { storeTokens, TokenSet } from '../src/auth/tokenManager';
import { config } from '../src/config';

// ---------------------------------------------------------------------------
// PKCE helpers
// ---------------------------------------------------------------------------

function generateCodeVerifier(): string {
  return crypto.randomBytes(32).toString('base64url');
}

function generateCodeChallenge(verifier: string): string {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

function generateState(): string {
  return crypto.randomBytes(16).toString('hex');
}

// ---------------------------------------------------------------------------
// Browser open (macOS)
// ---------------------------------------------------------------------------

function openBrowser(url: string): void {
  exec(`open "${url}"`, (err) => {
    if (err) {
      console.error('Could not open browser automatically.');
      console.log(`Please open this URL manually:\n${url}`);
    }
  });
}

// ---------------------------------------------------------------------------
// Exchange authorization code for tokens
// ---------------------------------------------------------------------------

async function exchangeCodeForTokens(
  code: string,
  codeVerifier: string
): Promise<TokenSet> {
  const params = new URLSearchParams({
    client_id: config.clientId,
    grant_type: 'authorization_code',
    code,
    redirect_uri: config.redirectUri,
    code_verifier: codeVerifier,
    scope: config.scopes.join(' '),
  });

  const response = await fetch(config.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });

  if (!response.ok) {
    const body = await response.text();
    throw new Error(`Token exchange failed (${response.status}): ${body}`);
  }

  const data = (await response.json()) as {
    access_token: string;
    refresh_token: string;
    expires_in: number;
    token_type: string;
  };

  if (!data.refresh_token) {
    throw new Error(
      'No refresh_token received. Ensure offline_access scope is requested and ' +
        '"Allow public client flows" is enabled in your Azure app registration.'
    );
  }

  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token,
    expiresAt: Date.now() + data.expires_in * 1000,
    tokenType: data.token_type,
  };
}

// ---------------------------------------------------------------------------
// Main PKCE flow
// ---------------------------------------------------------------------------

async function login(): Promise<void> {
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);
  const state = generateState();

  // Build the authorization URL
  const authParams = new URLSearchParams({
    client_id: config.clientId,
    response_type: 'code',
    redirect_uri: config.redirectUri,
    scope: config.scopes.join(' '),
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    prompt: 'select_account',
  });

  const authUrl = `${config.authorizeUrl}?${authParams.toString()}`;

  // Start local server to receive the redirect
  const authCode = await new Promise<string>((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (!req.url?.startsWith('/callback')) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }

      const url = new URL(req.url, `http://localhost:${config.redirectPort}`);
      const receivedState = url.searchParams.get('state');
      const code = url.searchParams.get('code');
      const error = url.searchParams.get('error');
      const errorDescription = url.searchParams.get('error_description');

      if (error) {
        const html = `
          <html><body>
            <h2>Authentication Failed</h2>
            <p>${errorDescription ?? error}</p>
            <p>You may close this window.</p>
          </body></html>`;
        res.writeHead(400, { 'Content-Type': 'text/html' });
        res.end(html);
        server.close();
        reject(new Error(`OAuth error: ${error} — ${errorDescription ?? ''}`));
        return;
      }

      if (receivedState !== state) {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('State mismatch — possible CSRF attack.');
        server.close();
        reject(new Error('OAuth state mismatch'));
        return;
      }

      if (!code) {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('No authorization code received.');
        server.close();
        reject(new Error('No authorization code in redirect'));
        return;
      }

      const html = `
        <html><body>
          <h2>Login Successful</h2>
          <p>Tokens stored in macOS Keychain. You may close this window.</p>
        </body></html>`;
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(html);
      server.close();
      resolve(code);
    });

    server.on('error', (err) => reject(err));

    server.listen(config.redirectPort, '127.0.0.1', () => {
      console.log(`\nListening for OAuth callback on http://localhost:${config.redirectPort}/callback`);
      console.log('Opening browser for UNC SSO login...\n');
      openBrowser(authUrl);
    });
  });

  console.log('Authorization code received. Exchanging for tokens...');
  const tokens = await exchangeCodeForTokens(authCode, codeVerifier);
  await storeTokens(tokens);

  const expiresIn = Math.round((tokens.expiresAt - Date.now()) / 1000);
  console.log(`\nTokens stored successfully in macOS Keychain.`);
  console.log(`Access token expires in: ${expiresIn}s`);
  console.log('You can now start the MCP server: npm run start');
}

login().catch((err: unknown) => {
  console.error('Login failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
