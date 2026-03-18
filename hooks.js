/**
 * n8n External Hooks for OIDC Authentication
 *
 * This file implements OIDC authentication support for n8n using only built-in Node.js modules.
 * It provides:
 * - OIDC discovery endpoint support
 * - Authorization code flow with PKCE (RFC 7636, required by Keycloak)
 * - User provisioning (JIT - Just In Time)
 * - Keycloak group -> n8n role mapping
 * - Frontend customization to show OIDC login button
 *
 * Environment Variables Required:
 * - OIDC_ISSUER_URL: The OIDC provider's issuer URL (e.g., https://auth.example.com)
 * - OIDC_CLIENT_ID: OAuth2 client ID
 * - OIDC_CLIENT_SECRET: OAuth2 client secret
 * - OIDC_REDIRECT_URI: The callback URL (e.g., https://n8n.example.com/auth/oidc/callback)
 *
 * Optional:
 * - OIDC_SCOPES: Space-separated list of scopes (default: "openid email profile groups")
 * - OIDC_GROUPS_CLAIM: Name of the claim containing groups (default: "groups")
 * - OIDC_ADMIN_GROUPS: Comma-separated list of groups that map to global:admin (default: "n8n-admins")
 * - OIDC_OWNER_GROUPS: Comma-separated list of groups that map to global:owner (first user always gets owner)
 */

const https = require('https');
const http = require('http');
const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');

// Configuration from environment
const config = {
  issuerUrl: process.env.OIDC_ISSUER_URL,
  clientId: process.env.OIDC_CLIENT_ID,
  clientSecret: process.env.OIDC_CLIENT_SECRET,
  redirectUri: process.env.OIDC_REDIRECT_URI,
  scopes: process.env.OIDC_SCOPES || 'openid email profile groups',
  groupsClaim: process.env.OIDC_GROUPS_CLAIM || 'groups',
  adminGroups: (process.env.OIDC_ADMIN_GROUPS || 'n8n-admins').split(',').map(g => g.trim()).filter(Boolean),
  ownerGroups: (process.env.OIDC_OWNER_GROUPS || '').split(',').map(g => g.trim()).filter(Boolean),
};

// Validate configuration
function validateConfig() {
  const missing = [];
  if (!config.issuerUrl) missing.push('OIDC_ISSUER_URL');
  if (!config.clientId) missing.push('OIDC_CLIENT_ID');
  if (!config.clientSecret) missing.push('OIDC_CLIENT_SECRET');
  if (!config.redirectUri) missing.push('OIDC_REDIRECT_URI');
  return missing;
}

// Cache for OIDC discovery document
let discoveryCache = null;
let discoveryCacheTime = 0;
const DISCOVERY_CACHE_TTL = 3600000; // 1 hour

/**
 * Make an HTTP/HTTPS request
 * @param {string} url - The URL to request
 * @param {object} options - Request options
 * @returns {Promise<{statusCode: number, headers: object, body: string}>}
 */
function makeRequest(url, options = {}) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const protocol = parsedUrl.protocol === 'https:' ? https : http;

    const reqOptions = {
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
      path: parsedUrl.pathname + parsedUrl.search,
      method: options.method || 'GET',
      headers: options.headers || {},
    };

    const req = protocol.request(reqOptions, (res) => {
      let body = '';
      res.on('data', (chunk) => (body += chunk));
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body,
        });
      });
    });

    req.on('error', reject);

    if (options.body) {
      req.write(options.body);
    }

    req.end();
  });
}

/**
 * Fetch OIDC discovery document
 * @returns {Promise<object>}
 */
async function fetchDiscoveryDocument() {
  const now = Date.now();
  if (discoveryCache && now - discoveryCacheTime < DISCOVERY_CACHE_TTL) {
    return discoveryCache;
  }

  const discoveryUrl = config.issuerUrl.replace(/\/$/, '') + '/.well-known/openid-configuration';
  const response = await makeRequest(discoveryUrl);

  if (response.statusCode !== 200) {
    throw new Error(`Failed to fetch OIDC discovery document: ${response.statusCode}`);
  }

  discoveryCache = JSON.parse(response.body);
  discoveryCacheTime = now;
  return discoveryCache;
}

/**
 * Generate a random string for state/nonce/PKCE
 * @param {number} length
 * @returns {string}
 */
function generateRandomString(length = 32) {
  return crypto.randomBytes(length).toString('hex');
}

/**
 * Generate PKCE code challenge from a code verifier (SHA-256, base64url encoded)
 * @param {string} codeVerifier
 * @returns {string}
 */
function generateCodeChallenge(codeVerifier) {
  return base64UrlEncode(crypto.createHash('sha256').update(codeVerifier).digest());
}

/**
 * Base64URL encode
 * @param {Buffer|string} input
 * @returns {string}
 */
function base64UrlEncode(input) {
  const base64 = Buffer.isBuffer(input) ? input.toString('base64') : Buffer.from(input).toString('base64');
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/**
 * Base64URL decode
 * @param {string} input
 * @returns {Buffer}
 */
function base64UrlDecode(input) {
  let base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) {
    base64 += '=';
  }
  return Buffer.from(base64, 'base64');
}

/**
 * Decode JWT without verification (for extracting claims)
 * @param {string} token
 * @returns {object}
 */
function decodeJwt(token) {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT format');
  }

  const payload = JSON.parse(base64UrlDecode(parts[1]).toString('utf8'));
  return payload;
}

/**
 * Exchange authorization code for tokens
 * @param {string} code
 * @param {string} codeVerifier - PKCE code verifier
 * @param {object} discovery
 * @returns {Promise<object>}
 */
async function exchangeCodeForTokens(code, codeVerifier, discovery) {
  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: config.redirectUri,
    client_id: config.clientId,
    client_secret: config.clientSecret,
    code_verifier: codeVerifier,
  });

  const response = await makeRequest(discovery.token_endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });

  if (response.statusCode !== 200) {
    console.error('Token exchange failed:', response.body);
    throw new Error(`Token exchange failed: ${response.statusCode}`);
  }

  return JSON.parse(response.body);
}

/**
 * Fetch user info from OIDC provider
 * @param {string} accessToken
 * @param {object} discovery
 * @returns {Promise<object>}
 */
async function fetchUserInfo(accessToken, discovery) {
  const response = await makeRequest(discovery.userinfo_endpoint, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (response.statusCode !== 200) {
    console.error('UserInfo fetch failed:', response.body);
    throw new Error(`UserInfo fetch failed: ${response.statusCode}`);
  }

  return JSON.parse(response.body);
}

/**
 * Resolve n8n role slug based on Keycloak groups.
 *
 * Priority:
 * 1. First user ever -> global:owner (regardless of groups)
 * 2. User in OIDC_OWNER_GROUPS -> global:owner
 * 3. User in OIDC_ADMIN_GROUPS -> global:admin
 * 4. Everyone else -> global:member
 *
 * @param {string[]} groups - Groups from the OIDC provider
 * @param {boolean} isFirstUser - Whether this is the first user on the instance
 * @returns {string} n8n role slug
 */
function resolveRole(groups, isFirstUser) {
  if (isFirstUser) return 'global:owner';
  const g = groups || [];
  if (config.ownerGroups.length > 0 && config.ownerGroups.some(og => g.includes(og))) return 'global:owner';
  if (config.adminGroups.some(ag => g.includes(ag))) return 'global:admin';
  return 'global:member';
}

/**
 * Create a signed cookie value
 * @param {object} payload
 * @param {string} secret
 * @param {number} expiresInSeconds
 * @returns {string}
 */
function createSignedCookie(payload, secret, expiresInSeconds = 900) {
  const exp = Math.floor(Date.now() / 1000) + expiresInSeconds;
  const data = JSON.stringify({ ...payload, exp });
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(data);
  const signature = hmac.digest('hex');
  return base64UrlEncode(data) + '.' + signature;
}

/**
 * Verify and decode a signed cookie
 * @param {string} cookie
 * @param {string} secret
 * @returns {object|null}
 */
function verifySignedCookie(cookie, secret) {
  try {
    const [dataB64, signature] = cookie.split('.');
    const data = base64UrlDecode(dataB64).toString('utf8');

    const hmac = crypto.createHmac('sha256', secret);
    hmac.update(data);
    const expectedSignature = hmac.digest('hex');

    if (signature !== expectedSignature) {
      return null;
    }

    const payload = JSON.parse(data);
    if (payload.exp && payload.exp < Date.now() / 1000) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

/**
 * Get the cookie signing secret derived from N8N_ENCRYPTION_KEY
 * @returns {string}
 */
function getCookieSecret() {
  const baseKey = process.env.N8N_ENCRYPTION_KEY || process.env.OIDC_CLIENT_SECRET || 'n8n-oidc-hook-secret';
  const hash = crypto.createHash('sha256').update(baseKey + '-oidc-state').digest('hex');
  return hash;
}

/**
 * Create the n8n auth token using n8n's JwtService
 * @param {object} user
 * @param {object} jwtService - n8n's JwtService instance
 * @returns {string}
 */
function createAuthToken(user, jwtService) {
  const payload = {
    id: user.id,
    hash: createUserHash(user),
    usedMfa: false,
  };

  return jwtService.sign(payload, { expiresIn: '7d' });
}

/**
 * Create user hash for JWT (mimics n8n's AuthService.createJWTHash)
 * @param {object} user
 * @returns {string}
 */
function createUserHash(user) {
  const payload = [user.email, user.password || ''];
  if (user.mfaEnabled && user.mfaSecret) {
    payload.push(user.mfaSecret.substring(0, 3));
  }
  return crypto.createHash('sha256').update(payload.join(':')).digest('base64').substring(0, 10);
}

/**
 * Check if email is valid
 * @param {string} email
 * @returns {boolean}
 */
function isValidEmail(email) {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
}

// n8n module paths (specific to the Docker image)
const N8N_DI_PATH = '/usr/local/lib/node_modules/n8n/node_modules/@n8n/di';
const N8N_JWT_SERVICE_PATH = '/usr/local/lib/node_modules/n8n/dist/services/jwt.service.js';

// Export the hooks
module.exports = {
  n8n: {
    /**
     * Called when n8n is ready -- registers custom routes for OIDC
     */
    ready: [
      async function (server, n8nConfig) {
        const missing = validateConfig();
        if (missing.length > 0) {
          console.warn(`[OIDC Hook] Missing configuration: ${missing.join(', ')}. OIDC disabled.`);
          return;
        }

        console.log('[OIDC Hook] Initializing OIDC authentication...');
        console.log(`[OIDC Hook] Admin groups: ${config.adminGroups.join(', ') || '(none)'}`);
        console.log(`[OIDC Hook] Owner groups: ${config.ownerGroups.join(', ') || '(none, first user only)'}`);

        // Get n8n's JwtService from the DI container
        const { Container } = require(N8N_DI_PATH);
        const { JwtService } = require(N8N_JWT_SERVICE_PATH);
        const jwtService = Container.get(JwtService);

        const { app } = server;
        const cookieSecret = getCookieSecret();

        const cookieOptions = {
          httpOnly: true,
          secure: process.env.N8N_PROTOCOL === 'https',
          sameSite: 'lax',
          maxAge: 15 * 60 * 1000, // 15 minutes
        };

        const authCookieOptions = {
          httpOnly: true,
          secure: process.env.N8N_PROTOCOL === 'https',
          sameSite: 'lax',
          maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
        };

        /**
         * OIDC Login endpoint -- redirects to the OIDC provider with PKCE
         */
        app.get('/auth/oidc/login', async (req, res) => {
          try {
            const discovery = await fetchDiscoveryDocument();

            const state = generateRandomString();
            const nonce = generateRandomString();
            const codeVerifier = generateRandomString(32);
            const codeChallenge = generateCodeChallenge(codeVerifier);

            res.cookie('n8n-oidc-state', createSignedCookie({ state }, cookieSecret), cookieOptions);
            res.cookie('n8n-oidc-nonce', createSignedCookie({ nonce }, cookieSecret), cookieOptions);
            res.cookie('n8n-oidc-pkce', createSignedCookie({ codeVerifier }, cookieSecret), cookieOptions);

            const authUrl = new URL(discovery.authorization_endpoint);
            authUrl.searchParams.set('client_id', config.clientId);
            authUrl.searchParams.set('redirect_uri', config.redirectUri);
            authUrl.searchParams.set('response_type', 'code');
            authUrl.searchParams.set('scope', config.scopes);
            authUrl.searchParams.set('state', state);
            authUrl.searchParams.set('nonce', nonce);
            authUrl.searchParams.set('code_challenge', codeChallenge);
            authUrl.searchParams.set('code_challenge_method', 'S256');

            res.redirect(authUrl.toString());
          } catch (error) {
            console.error('[OIDC Hook] Login error:', error);
            res.status(500).send('OIDC configuration error. Please check the logs.');
          }
        });

        /**
         * OIDC Callback endpoint -- handles the authorization code exchange
         */
        app.get('/auth/oidc/callback', async (req, res) => {
          try {
            const { code, state, error, error_description } = req.query;

            if (error) {
              console.error('[OIDC Hook] OIDC error:', error, error_description);
              return res.redirect('/signin?error=' + encodeURIComponent(error_description || error));
            }

            if (!code || !state) {
              return res.redirect('/signin?error=' + encodeURIComponent('Missing authorization code or state'));
            }

            const stateCookie = req.cookies['n8n-oidc-state'];
            const nonceCookie = req.cookies['n8n-oidc-nonce'];
            const pkceCookie = req.cookies['n8n-oidc-pkce'];

            if (!stateCookie || !nonceCookie || !pkceCookie) {
              return res.redirect('/signin?error=' + encodeURIComponent('Missing state cookies - session expired'));
            }

            const statePayload = verifySignedCookie(stateCookie, cookieSecret);
            const noncePayload = verifySignedCookie(nonceCookie, cookieSecret);
            const pkcePayload = verifySignedCookie(pkceCookie, cookieSecret);

            if (!statePayload || statePayload.state !== state) {
              return res.redirect('/signin?error=' + encodeURIComponent('Invalid state - possible CSRF attack'));
            }

            res.clearCookie('n8n-oidc-state');
            res.clearCookie('n8n-oidc-nonce');
            res.clearCookie('n8n-oidc-pkce');

            const discovery = await fetchDiscoveryDocument();
            const tokens = await exchangeCodeForTokens(code, pkcePayload.codeVerifier, discovery);

            if (tokens.id_token) {
              const idTokenClaims = decodeJwt(tokens.id_token);
              if (noncePayload && idTokenClaims.nonce !== noncePayload.nonce) {
                return res.redirect('/signin?error=' + encodeURIComponent('Invalid nonce - possible replay attack'));
              }
            }

            let userInfo;
            try {
              userInfo = await fetchUserInfo(tokens.access_token, discovery);
            } catch (e) {
              if (tokens.id_token) {
                userInfo = decodeJwt(tokens.id_token);
              } else {
                throw e;
              }
            }

            if (!userInfo.email || !isValidEmail(userInfo.email)) {
              return res.redirect('/signin?error=' + encodeURIComponent('No valid email in OIDC response'));
            }

            const groups = userInfo[config.groupsClaim] || [];
            console.log(`[OIDC Hook] User ${userInfo.email} groups: [${groups.join(', ')}]`);

            const { User } = this.dbCollections;

            let user = await User.findOne({
              where: { email: userInfo.email },
              relations: ['role'],
            });

            if (!user) {
              const userCount = await User.count();
              const isFirstUser = userCount === 0;
              const roleSlug = resolveRole(groups, isFirstUser);

              const userData = {
                email: userInfo.email,
                firstName: userInfo.given_name || userInfo.name?.split(' ')[0] || 'User',
                lastName: userInfo.family_name || userInfo.name?.split(' ').slice(1).join(' ') || '',
                password: crypto.randomBytes(32).toString('hex'),
                role: { slug: roleSlug },
              };

              const result = await User.createUserWithProject(userData);
              user = result.user;

              console.log(`[OIDC Hook] Created user ${userInfo.email} with role ${roleSlug}`);
            } else {
              // Update role on every login so group changes in Keycloak are reflected immediately.
              // global:owner is never downgraded automatically.
              const currentRole = user.role?.slug || 'global:member';
              if (currentRole !== 'global:owner') {
                const newRole = resolveRole(groups, false);
                if (newRole !== currentRole) {
                  user.role = { slug: newRole };
                  await User.save(user);
                  console.log(`[OIDC Hook] Updated role for ${userInfo.email}: ${currentRole} -> ${newRole}`);
                }
              }
            }

            if (!user) {
              return res.redirect('/signin?error=' + encodeURIComponent('Failed to create or find user'));
            }

            const authToken = createAuthToken(user, jwtService);
            res.cookie('n8n-auth', authToken, authCookieOptions);
            res.redirect('/');
          } catch (error) {
            console.error('[OIDC Hook] Callback error:', error);
            res.redirect('/signin?error=' + encodeURIComponent('Authentication failed: ' + error.message));
          }
        });

        /**
         * Serve the frontend customization script
         */
        app.get('/assets/oidc-frontend-hook.js', (req, res) => {
          res.type('text/javascript; charset=utf-8');
          res.set('Cache-Control', 'public, max-age=3600');
          res.send(getFrontendScript());
        });

        console.log('[OIDC Hook] OIDC routes registered:');
        console.log('  - GET /auth/oidc/login');
        console.log('  - GET /auth/oidc/callback');
        console.log('  - GET /assets/oidc-frontend-hook.js');
      },
    ],
  },

  frontend: {
    settings: [
      async function (frontendSettings) {
        const missing = validateConfig();
        if (missing.length > 0) {
          return;
        }

        frontendSettings.sso = frontendSettings.sso || {};
        frontendSettings.sso.oidc = {
          loginEnabled: true,
          loginUrl: '/auth/oidc/login',
          callbackUrl: config.redirectUri,
        };

        frontendSettings.userManagement = frontendSettings.userManagement || {};
        frontendSettings.userManagement.authenticationMethod = 'oidc';

        frontendSettings.enterprise = frontendSettings.enterprise || {};
        frontendSettings.enterprise.oidc = true;

        console.log('[OIDC Hook] Frontend settings configured for OIDC');
      },
    ],
  },
};

/**
 * Generate the frontend customization script (runs in the browser)
 */
function getFrontendScript() {
  return `
/**
 * n8n OIDC Frontend Customization
 *
 * Replaces the login form with an SSO button.
 * To access the normal login form, add ?showLogin=true to the URL.
 */
(function() {
	'use strict';

	function shouldShowNormalLogin() {
		return new URLSearchParams(window.location.search).get('showLogin') === 'true';
	}

	function isSigninPage() {
		return window.location.pathname === '/signin' || window.location.pathname === '/login';
	}

	function displayError(form) {
		var error = new URLSearchParams(window.location.search).get('error');
		if (!error || !form || form.querySelector('#oidc-error')) return;

		var errorDiv = document.createElement('div');
		errorDiv.id = 'oidc-error';
		errorDiv.style.cssText = 'background: var(--color-danger-tint-1, #fee); border: 1px solid var(--color-danger, #fcc); color: var(--color-danger, #c00); padding: 12px; border-radius: 4px; margin: 16px 0;';
		errorDiv.textContent = decodeURIComponent(error);

		var heading = form.querySelector('div[class*="_heading_"]');
		if (heading) heading.after(errorDiv);
		else form.prepend(errorDiv);
	}

	function injectSsoButton() {
		if (shouldShowNormalLogin()) return;
		if (!isSigninPage()) return;

		var form = document.querySelector('[data-test-id="auth-form"]');
		if (!form || form.querySelector('#oidc-sso-button')) return;

		var existingButton = form.querySelector('[data-test-id="form-submit-button"]');
		var buttonClasses = existingButton ? existingButton.className : '';

		form.querySelectorAll('div[class*="_inputsContainer_"], div[class*="_buttonsContainer_"], div[class*="_actionContainer_"]')
			.forEach(function(el) { el.style.display = 'none'; });

		var ssoContainer = document.createElement('div');
		ssoContainer.id = 'oidc-sso-container';
		ssoContainer.style.cssText = 'text-align: center;';

		var button = document.createElement('button');
		button.id = 'oidc-sso-button';
		button.type = 'button';
		button.textContent = 'Sign in with SSO';
		button.onclick = function() { window.location.href = '/auth/oidc/login'; };

		if (buttonClasses) {
			button.className = buttonClasses;
			button.style.width = '100%';
		} else {
			button.style.cssText = 'width: 100%; padding: 12px 24px; font-size: 14px; font-weight: 600; color: white; background: var(--color-primary, #ea4b30); border: none; border-radius: 4px; cursor: pointer;';
		}

		var adminLink = document.createElement('p');
		adminLink.style.cssText = 'margin-top: 16px; font-size: 12px; color: var(--color-text-light, #666);';
		adminLink.textContent = 'Admin? ';

		var emailLink = document.createElement('a');
		emailLink.href = '?showLogin=true';
		emailLink.textContent = 'Sign in with email';
		emailLink.style.color = 'var(--color-primary, #ea4b30)';
		adminLink.appendChild(emailLink);

		ssoContainer.appendChild(button);
		ssoContainer.appendChild(adminLink);

		var heading = form.querySelector('div[class*="_heading_"]');
		if (heading) heading.after(ssoContainer);
		else form.prepend(ssoContainer);

		displayError(form);
	}

	function observeAndInject() {
		if (shouldShowNormalLogin() || !isSigninPage()) return;

		injectSsoButton();

		var observer = new MutationObserver(function() {
			if (isSigninPage() && !shouldShowNormalLogin()) {
				var form = document.querySelector('[data-test-id="auth-form"]');
				if (form && !form.querySelector('#oidc-sso-button')) {
					injectSsoButton();
				}
			}
		});

		observer.observe(document.body, { childList: true, subtree: true });
		setTimeout(function() { observer.disconnect(); }, 10000);
	}

	function handleNavigation() {
		var origPush = history.pushState;
		var origReplace = history.replaceState;

		history.pushState = function() {
			origPush.apply(this, arguments);
			setTimeout(observeAndInject, 100);
		};

		history.replaceState = function() {
			origReplace.apply(this, arguments);
			setTimeout(observeAndInject, 100);
		};

		window.addEventListener('popstate', function() {
			setTimeout(observeAndInject, 100);
		});
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', function() {
			observeAndInject();
			handleNavigation();
		});
	} else {
		observeAndInject();
		handleNavigation();
	}

	setTimeout(observeAndInject, 500);
	setTimeout(observeAndInject, 1000);

	console.log('[OIDC Hook] Frontend customization loaded');
})();
`;
}
