import crypto from 'crypto';
import http from 'http';
import { exec } from 'child_process';
import keytar from 'keytar';
import { config } from '../config';

// =============================================================================
// Section 1 — Constants & types
// =============================================================================

const KEYCHAIN_SERVICE = 'outlook-mcp';
const KEYCHAIN_ACCOUNT = 'tokens';

/** Normalized token set stored in the macOS Keychain. */
export interface TokenSet {
  accessToken: string;
  refreshToken: string;
  /** Unix timestamp in milliseconds when the access token expires. */
  expiresAt: number;
  tokenType: string;
}

/** Raw shape of a successful Microsoft token endpoint response. */
interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
}

/** Ephemeral PKCE session — lives only in memory during the login flow. */
interface PkceSession {
  codeVerifier: string;
  state: string;
}

// =============================================================================
// Section 2 — PKCE crypto utilities
// =============================================================================

/**
 * Produces a cryptographically random code verifier.
 *
 * RFC 7636 requires 43–128 unreserved ASCII characters.
 * 32 bytes → 43-char base64url string (256 bits of entropy).
 */
function generateCodeVerifier(): string {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Derives the code challenge from the verifier using S256.
 *
 * Microsoft only accepts S256 — not plain — for public clients.
 * BASE64URL(SHA256(ASCII(code_verifier)))
 */
function generateCodeChallenge(verifier: string): string {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

/**
 * Generates a random state token for CSRF protection.
 *
 * 16 bytes → 32-char hex string (128 bits of entropy).
 * The same value is embedded in the authorization URL and validated
 * when the redirect arrives — an attacker cannot guess or forge it.
 */
function generateState(): string {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Compares two strings in constant time to prevent timing side-channels.
 *
 * Ordinary string equality (`===`) short-circuits on the first differing
 * character, leaking how many bytes matched. timingSafeEqual always takes
 * the same amount of time regardless of where the strings diverge.
 */
function timingSafeEqual(a: string, b: string): boolean {
  // Length difference is not secret, so we can check it up-front.
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return crypto.timingSafeEqual(bufA, bufB);
}

// =============================================================================
// Section 3 — macOS Keychain I/O via keytar
// =============================================================================

/** Persists the full token set as JSON in the macOS Keychain. */
export async function storeTokens(tokens: TokenSet): Promise<void> {
  await keytar.setPassword(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, JSON.stringify(tokens));
}

/**
 * Loads the stored token set from the Keychain.
 * Returns null if no entry exists (user has never logged in).
 */
export async function loadTokens(): Promise<TokenSet | null> {
  const raw = await keytar.getPassword(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
  if (!raw) return null;
  return JSON.parse(raw) as TokenSet;
}

/** Removes the stored token set from the Keychain (logout). */
export async function clearTokens(): Promise<void> {
  await keytar.deletePassword(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
}

// =============================================================================
// Section 4 — HTTP callback server
// =============================================================================

/**
 * Starts a one-shot HTTP server on 127.0.0.1:<port> that waits for the
 * Microsoft redirect, validates the state parameter, and resolves with the
 * authorization code.
 *
 * Design notes:
 *  - Bound to 127.0.0.1 only — never reachable from outside the machine.
 *  - State comparison uses timingSafeEqual to prevent timing attacks.
 *  - A 90-second timeout rejects the promise if the user never finishes the
 *    browser flow, so the process does not hang indefinitely.
 *  - The server is closed immediately after the first valid /callback hit
 *    (or on any terminal error), so the port is freed promptly.
 */
function waitForAuthCode(expectedState: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const server = http.createServer((req, res) => {
      // Ignore anything that isn't the redirect path.
      if (!req.url?.startsWith('/callback')) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }

      const url = new URL(req.url, `http://localhost:${config.redirectPort}`);
      const receivedState = url.searchParams.get('state') ?? '';
      const code = url.searchParams.get('code');
      const error = url.searchParams.get('error');
      const errorDescription = url.searchParams.get('error_description');

      // Helper: send HTML response, close server, then settle the promise.
      const finish = (status: number, html: string, cb: () => void): void => {
        res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html, () => {
          server.close();
          clearTimeout(deadline);
          cb();
        });
      };

      // 1. Provider returned an error (e.g. user denied consent).
      if (error) {
        finish(
          400,
          `<html><body>
            <h2>Authentication Failed</h2>
            <p><strong>${error}</strong>: ${errorDescription ?? 'No description provided.'}</p>
            <p>You may close this window.</p>
          </body></html>`,
          () => reject(new Error(`OAuth error "${error}": ${errorDescription ?? ''}`))
        );
        return;
      }

      // 2. CSRF check — reject if state does not match what we sent.
      if (!timingSafeEqual(receivedState, expectedState)) {
        finish(
          400,
          `<html><body>
            <h2>Authentication Failed</h2>
            <p>State parameter mismatch — possible CSRF attack. Request rejected.</p>
            <p>You may close this window and try again.</p>
          </body></html>`,
          () => reject(new Error('OAuth state mismatch — possible CSRF attack'))
        );
        return;
      }

      // 3. No code — shouldn't happen if state matched, but guard anyway.
      if (!code) {
        finish(
          400,
          `<html><body>
            <h2>Authentication Failed</h2>
            <p>No authorization code was returned by the identity provider.</p>
            <p>You may close this window.</p>
          </body></html>`,
          () => reject(new Error('No authorization code in redirect'))
        );
        return;
      }

      // 4. Happy path.
      finish(
        200,
        `<html><body>
          <h2>Login Successful</h2>
          <p>Tokens have been stored securely in the macOS Keychain.</p>
          <p>You may close this window.</p>
        </body></html>`,
        () => resolve(code)
      );
    });

    // Reject if the port is already in use or another OS error occurs.
    server.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(deadline);
      if (err.code === 'EADDRINUSE') {
        reject(
          new Error(
            `OAuth callback port ${config.redirectPort} is already in use.\n` +
              `  Find what is holding it:  lsof -i :${config.redirectPort}\n` +
              `  Use a different port:     add REDIRECT_PORT=3334 to your .env\n` +
              `  (Remember to update the redirect URI in your Azure app registration to match.)`
          )
        );
      } else {
        reject(err);
      }
    });

    // 90-second safety net — close the server and reject if user never finishes.
    const deadline = setTimeout(() => {
      server.close();
      reject(new Error('Login timed out after 90 seconds. Run npm run login again.'));
    }, 90_000);

    // Bind only to localhost — not 0.0.0.0.
    server.listen(config.redirectPort, '127.0.0.1', () => {
      process.stderr.write(
        `Listening for OAuth callback on http://localhost:${config.redirectPort}/callback\n`
      );
    });
  });
}

// =============================================================================
// Section 5 — Token exchange (authorization code → tokens)
// =============================================================================

/**
 * Exchanges the one-time authorization code for an access + refresh token pair.
 *
 * Microsoft verifies that SHA256(codeVerifier) matches the code_challenge that
 * was sent with the authorization request — this is the PKCE guarantee.
 * Without the verifier, a stolen authorization code is useless.
 */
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

  const data = (await response.json()) as TokenResponse;

  if (!data.refresh_token) {
    throw new Error(
      'Microsoft did not return a refresh_token. ' +
        'Verify that:\n' +
        '  1. The "offline_access" scope is included.\n' +
        '  2. "Allow public client flows" is enabled in your Azure app registration.\n' +
        '  3. The app is registered as a Mobile/Desktop platform (not Web).'
    );
  }

  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token,
    expiresAt: Date.now() + data.expires_in * 1000,
    tokenType: data.token_type,
  };
}

// =============================================================================
// Section 6 — Silent refresh
// =============================================================================

/**
 * Returns true when the access token is within 60 seconds of expiry.
 * The buffer ensures we never hand a token to Graph that expires in-flight.
 */
export function isExpired(tokens: TokenSet): boolean {
  return Date.now() >= tokens.expiresAt - 60_000;
}

/**
 * Silently exchanges the refresh token for a new access token.
 *
 * Microsoft may also rotate the refresh token — if it does, the new one
 * is included in the response. We always write back whatever was received
 * so the Keychain stays current. If the refresh fails (consent revoked,
 * session expired), we throw a clear message asking the user to re-login
 * rather than crashing with a cryptic 401.
 */
export async function refreshAccessToken(tokens: TokenSet): Promise<TokenSet> {
  const params = new URLSearchParams({
    client_id: config.clientId,
    grant_type: 'refresh_token',
    refresh_token: tokens.refreshToken,
    scope: config.scopes.join(' '),
  });

  let response: Response;
  try {
    response = await fetch(config.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
    });
  } catch (networkErr) {
    throw new Error(
      `Token refresh failed — network error: ${String(networkErr)}. ` +
        'Check your internet connection.'
    );
  }

  if (!response.ok) {
    const body = await response.text();

    // Microsoft uses several error codes when interactive re-authentication is
    // required. All three mean the stored tokens can no longer be used silently:
    //   invalid_grant      — refresh token expired, revoked, or invalidated
    //                        (e.g. password change, admin token revocation)
    //   consent_required   — a new permission scope requires user consent
    //   interaction_required — MFA, Terms of Use, or conditional access policy
    const requiresRelogin =
      body.includes('invalid_grant') ||
      body.includes('consent_required') ||
      body.includes('interaction_required');

    if (response.status === 400 && requiresRelogin) {
      // Clear the stale tokens so the next login() call starts fresh rather
      // than looping on the same unusable refresh token.
      await clearTokens();
      throw new Error(
        'Session expired or consent was revoked — interactive login required.\n' +
          'Run: npm run login\n' +
          'If the problem persists, verify the app still has the required ' +
          'permissions in your Azure portal registration.'
      );
    }

    // Non-revocation HTTP error (e.g. 500 from Microsoft, network timeout
    // handled above). Parse error_description from the JSON body when present
    // — it is more readable than the raw error string.
    let detail = body;
    try {
      const parsed = JSON.parse(body) as { error_description?: string };
      if (typeof parsed.error_description === 'string') {
        detail = parsed.error_description;
      }
    } catch { /* body was not JSON — use raw text as-is */ }

    throw new Error(`Token refresh failed (HTTP ${response.status}): ${detail}`);
  }

  const data = (await response.json()) as TokenResponse;

  const refreshed: TokenSet = {
    accessToken: data.access_token,
    // Use the new refresh token if Microsoft rotated it, otherwise keep existing.
    refreshToken: data.refresh_token ?? tokens.refreshToken,
    expiresAt: Date.now() + data.expires_in * 1000,
    tokenType: data.token_type,
  };

  await storeTokens(refreshed);
  return refreshed;
}

// =============================================================================
// Section 7 — getValidTokens() — auto-refresh entry point
// =============================================================================

/**
 * Returns a guaranteed-valid TokenSet for immediate use with the Graph API.
 *
 * Called by graphClient.ts before every API request. The caller never needs
 * to know about PKCE, Keychain, or token expiry — this function handles all
 * of it transparently:
 *
 *   1. Load from Keychain (null → user hasn't logged in).
 *   2. If expired → silently refresh and write back to Keychain.
 *   3. Return valid tokens.
 */
export async function getValidTokens(): Promise<TokenSet> {
  const tokens = await loadTokens();
  if (!tokens) {
    throw new Error(
      'Not authenticated. Run: npm run login\n' +
        'Make sure AZURE_CLIENT_ID and AZURE_TENANT_ID are set in your .env file.'
    );
  }
  if (isExpired(tokens)) {
    return refreshAccessToken(tokens);
  }
  return tokens;
}

// =============================================================================
// Section 8 — login() — full PKCE orchestration (exported for scripts/login.ts)
// =============================================================================

/**
 * Runs the complete PKCE authorization code flow:
 *
 *   1. Generate code_verifier, code_challenge, and state (all in memory only).
 *   2. Build the Microsoft authorization URL.
 *   3. Start the local HTTP callback server on 127.0.0.1:3333.
 *   4. Open the user's default browser to the authorization URL.
 *   5. Wait (up to 90s) for Microsoft to redirect back with the auth code.
 *   6. Validate the state parameter against CSRF.
 *   7. Exchange the code + verifier for tokens via the token endpoint.
 *   8. Store the tokens in the macOS Keychain.
 *
 * The code_verifier never leaves this process. An attacker who intercepts
 * the redirect cannot use the authorization code without it.
 */
export async function login(): Promise<TokenSet> {
  const session: PkceSession = {
    codeVerifier: generateCodeVerifier(),
    state: generateState(),
  };

  const codeChallenge = generateCodeChallenge(session.codeVerifier);

  const authParams = new URLSearchParams({
    client_id: config.clientId,
    response_type: 'code',
    redirect_uri: config.redirectUri,
    scope: config.scopes.join(' '),
    state: session.state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    // Force account picker so UNC SSO always surfaces, even if a consumer
    // Microsoft account is already signed in to the browser.
    prompt: 'select_account',
  });

  const authUrl = `${config.authorizeUrl}?${authParams.toString()}`;

  // Start the server before opening the browser so the redirect target
  // is ready by the time the browser arrives at the login page.
  const codePromise = waitForAuthCode(session.state);

  // Open the browser on macOS. If exec fails, print the URL manually.
  exec(`open "${authUrl}"`, (err) => {
    if (err) {
      process.stderr.write(
        'Could not open browser automatically. Please visit:\n' + authUrl + '\n'
      );
    } else {
      process.stderr.write('Browser opened — complete the UNC SSO login.\n');
    }
  });

  const code = await codePromise;

  process.stderr.write('Authorization code received. Exchanging for tokens...\n');
  const tokens = await exchangeCodeForTokens(code, session.codeVerifier);
  await storeTokens(tokens);

  return tokens;
}
