import { JMAPClient } from '@/lib/jmap/client';
import { useAccountStore } from '@/stores/account-store';
import { debug } from '@/lib/debug';
import { apiFetch, getPathPrefix, withBasePath } from '@/lib/browser-navigation';
import { evictAccount } from '@/lib/account-state-manager';
import { takeRedirectAfterLogin } from '@/lib/auth/parked-sign-in';
import type { AuthGet, AuthSet } from './types';
import { holdClient } from './connected-clients';
import { bindClientStatusHandlers } from './client-events';
import { loadIdentities, resumeSettingsSync, syncAccountDisplayName } from './identities';
import {
  isLeavingForProviderLogout,
  markSessionExpired,
  navigateToLogin,
  saveRedirectAfterLogin,
} from './login-redirect';
import { getClientRateLimitState, initializeFeatureStores, notifySignedIn } from './session-activation';

/**
 * Server-held sign-in (lib/server-session). The session lives on the server
 * behind an httpOnly cookie, so start-up is one question - who is signed in? -
 * and the answer survives reloads, new tabs and restarts alike. There is no
 * token here to refresh, cache or lose.
 */

/** Off to the provider's sign-in, back to `returnTo` afterwards. */
export function startServerSignIn(options: { returnTo?: string; prompt?: 'login'; persistent?: boolean } = {}): void {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams();
  // The server adds the mount prefix itself; a path that already carries it would get it twice.
  const prefix = getPathPrefix();
  const unprefixed = (path: string) => (prefix && path.startsWith(prefix) ? path.slice(prefix.length) || '/' : path);
  const here = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  const fallback = takeRedirectAfterLogin(window.location.pathname.includes('/login') ? '/' : here);
  params.set('returnTo', unprefixed(options.returnTo ?? fallback));
  if (options.prompt) params.set('prompt', options.prompt);
  if (options.persistent === false) params.set('persistent', '0');
  window.location.assign(withBasePath(`/api/session/signin?${params.toString()}`));
}

/**
 * The server says the sign-in is over (revoked, expired, signed out elsewhere).
 * The page says so and waits: leaving for another site is the person's call,
 * never something the app does behind their back.
 */
export function serverSessionEnded(): void {
  if (typeof window === 'undefined' || isLeavingForProviderLogout()) return;
  markSessionExpired();
  navigateToLogin();
}

export async function restoreServerSession(set: AuthSet, get: AuthGet): Promise<void> {
  set({ isLoading: true, client: null });
  const unauthenticated = { isLoading: false, isAuthenticated: false, client: null, activeAccountId: null } as const;
  let response: Response;
  try {
    response = await apiFetch('/api/session', { cache: 'no-store' });
  } catch {
    set({ ...unauthenticated, error: 'connection_failed' });
    return;
  }
  if (response.status === 401) {
    saveRedirectAfterLogin();
    set(unauthenticated);
    return;
  }
  if (!response.ok) {
    set({ ...unauthenticated, error: 'connection_failed' });
    return;
  }
  const { user } = (await response.json()) as { user: { username: string; name: string } };

  // This browser has exactly one sign-in: the session's. Entries left from
  // anything else (an earlier sign-in, another mode) are not part of it.
  const accountStore = useAccountStore.getState();
  const existing = accountStore.accounts.find((a) => a.authMode === 'session' && a.username === user.username);
  for (const other of accountStore.accounts) {
    if (other.id !== existing?.id) {
      evictAccount(other.id);
      accountStore.removeAccount(other.id, 'evicted');
    }
  }

  const serverUrl = `${window.location.origin}${withBasePath('/api/mail')}`;
  const displayName = user.name || user.username;
  const accountId = existing?.id ?? accountStore.addAccount({
    label: displayName,
    serverUrl,
    username: user.username,
    authMode: 'session',
    rememberMe: true,
    displayName,
    email: user.username,
    lastLoginAt: Date.now(),
    isConnected: false,
    hasError: false,
    isDefault: true,
  });
  if (existing && existing.serverUrl !== serverUrl) accountStore.updateAccount(accountId, { serverUrl });

  const client = JMAPClient.withServerSession(serverUrl, user.username, serverSessionEnded);
  bindClientStatusHandlers(client, set, get, accountId);
  try {
    await client.connect();
  } catch (error) {
    if (error instanceof Error && error.message === 'Session ended') return; // serverSessionEnded navigates
    debug.error('Server session: connect failed', error);
    accountStore.updateAccount(accountId, { isConnected: false, hasError: true, errorMessage: 'Server unreachable' });
    set({ ...unauthenticated, error: 'connection_failed' });
    return;
  }
  holdClient(accountId, client);
  accountStore.setActiveAccount(accountId);
  accountStore.updateAccount(accountId, { isConnected: true, hasError: false });
  initializeFeatureStores(client);
  set({
    isAuthenticated: true,
    isLoading: false,
    serverUrl,
    username: user.username,
    client,
    ...getClientRateLimitState(client),
    authMode: 'session',
    rememberMe: true,
    accessToken: null,
    tokenExpiresAt: null,
    connectionLost: false,
    error: null,
    activeAccountId: accountId,
  });
  const identitiesLoaded = client.getIdentities()
    .then((raw) => {
      if (get().client !== client) return;
      const { identities, primaryIdentity } = loadIdentities(raw, user.username);
      set({ identities, primaryIdentity });
    })
    .catch((err) => debug.error('Failed to load identities:', err));
  void syncAccountDisplayName(accountId, client);
  resumeSettingsSync(set, { id: accountId, username: user.username, serverUrl }, identitiesLoaded);
  notifySignedIn(get());
}

/** Sign-out of a server-held session: the URL that ends the provider's session too, if any. */
export async function endServerSession(): Promise<string | null> {
  try {
    const response = await apiFetch('/api/session', { method: 'DELETE' });
    if (!response.ok) return null;
    const { endSessionUrl } = (await response.json()) as { endSessionUrl: string | null };
    return endSessionUrl;
  } catch {
    return null;
  }
}
