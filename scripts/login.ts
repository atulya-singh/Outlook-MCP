/**
 * Entry point for the PKCE login flow.
 * All auth logic lives in src/auth/tokenManager.ts.
 *
 * Run: npm run login
 */

import dotenv from 'dotenv';
dotenv.config();

import { login } from '../src/auth/tokenManager';

login()
  .then((tokens) => {
    const expiresInSeconds = Math.round((tokens.expiresAt - Date.now()) / 1000);
    console.log('Tokens stored in macOS Keychain.');
    console.log(`Access token expires in: ${expiresInSeconds}s`);
    console.log('Start the MCP server: npm run start');
  })
  .catch((err: unknown) => {
    console.error('Login failed:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
