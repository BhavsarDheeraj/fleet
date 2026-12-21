// Optional dashboard sign-in with any OpenID Connect provider (Microsoft Entra ID, Google, Okta, Keycloak, ...).
// Authorization code flow with PKCE. The ID token comes straight from the token endpoint over TLS and is still
// signature-checked against the provider's published keys. Configured by a superadmin on the dashboard.
import { createPublicKey, createVerify, type JsonWebKey } from "node:crypto";

export interface OidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
}

export interface OidcIdentity {
  email: string;
  name: string;
  subject: string;
}

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

type Jwk = JsonWebKey & { kid?: string };

const b64urlJson = (part: string) => JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
const SCOPES = "openid profile email";

export class OidcProvider {
  readonly config: OidcConfig;
  private discovery: { doc: Discovery; fetchedAt: number } | null = null;
  private jwks: { keys: Jwk[]; fetchedAt: number } | null = null;

  constructor(config: OidcConfig) {
    this.config = { ...config, issuer: config.issuer.replace(/\/+$/, "") };
  }

  /** Reads `<issuer>/.well-known/openid-configuration`, cached for an hour. */
  async discover(): Promise<Discovery> {
    if (this.discovery && Date.now() - this.discovery.fetchedAt < 3600_000) return this.discovery.doc;
    const res = await fetch(`${this.config.issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(15_000) });
    if (!res.ok) throw new Error(`Could not read the provider's OpenID configuration (${res.status})`);
    const doc = (await res.json()) as Discovery;
    for (const k of ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"] as const) {
      if (typeof doc[k] !== "string") throw new Error(`The provider's OpenID configuration has no ${k}`);
    }
    if (doc.issuer.replace(/\/+$/, "") !== this.config.issuer) {
      throw new Error(`Issuer mismatch: configured ${this.config.issuer}, provider says ${doc.issuer}`);
    }
    this.discovery = { doc, fetchedAt: Date.now() };
    return doc;
  }

  async authorizeUrl(redirectUri: string, state: string, nonce: string, challenge: string): Promise<string> {
    const url = new URL((await this.discover()).authorization_endpoint);
    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", SCOPES);
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    url.searchParams.set("prompt", "select_account");
    return url.toString();
  }

  async exchange(code: string, redirectUri: string, verifier: string, nonce: string): Promise<OidcIdentity> {
    const { token_endpoint } = await this.discover();
    const res = await fetch(token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: this.config.clientId,
        client_secret: this.config.clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }),
      signal: AbortSignal.timeout(20_000),
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok || typeof data.id_token !== "string") {
      throw new Error(`Sign-in failed: ${String(data.error_description ?? data.error ?? res.status).split("\n")[0]}`);
    }
    const claims = await this.verifyIdToken(data.id_token);
    if (claims.nonce !== nonce) throw new Error("Sign-in response did not match this attempt; try again");
    if (claims.email_verified === false || claims.email_verified === "false") throw new Error("Your email is not verified with the provider");
    // Entra ID puts the sign-in name in preferred_username when the email claim isn't released.
    const email = String(claims.email ?? claims.preferred_username ?? "").toLowerCase();
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) throw new Error("The provider did not return an email for this user");
    return { email, name: String(claims.name ?? email), subject: String(claims.sub ?? "") };
  }

  private async signingKey(kid: string | undefined): Promise<Jwk> {
    const find = () => this.jwks?.keys.find((k) => (kid ? k.kid === kid : (k as { use?: string }).use !== "enc"));
    // Refetch when the key is unknown (providers rotate keys), at most once a minute.
    if (!find() && (!this.jwks || Date.now() - this.jwks.fetchedAt > 60_000)) {
      const res = await fetch((await this.discover()).jwks_uri, { signal: AbortSignal.timeout(15_000) });
      if (!res.ok) throw new Error(`Could not load the provider's signing keys (${res.status})`);
      this.jwks = { keys: ((await res.json()) as { keys: Jwk[] }).keys, fetchedAt: Date.now() };
    }
    const key = find();
    if (!key) throw new Error("ID token is signed with an unknown key");
    return key;
  }

  async verifyIdToken(token: string): Promise<Record<string, unknown>> {
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("Malformed ID token");
    const [h, p, s] = parts as [string, string, string];
    const header = b64urlJson(h);
    if (header.alg !== "RS256") throw new Error("Unexpected ID token algorithm (only RS256 is accepted)");
    const jwk = await this.signingKey(typeof header.kid === "string" ? header.kid : undefined);
    const ok = createVerify("RSA-SHA256")
      .update(`${h}.${p}`)
      .verify(createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(s, "base64url"));
    if (!ok) throw new Error("ID token signature is invalid");

    const claims = b64urlJson(p);
    const now = Date.now() / 1000;
    const skew = 300;
    const { issuer } = await this.discover();
    if (claims.iss !== issuer) throw new Error("ID token is from a different issuer");
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(this.config.clientId)) throw new Error("ID token is for a different app");
    if (aud.length > 1 && claims.azp !== undefined && claims.azp !== this.config.clientId) throw new Error("ID token is for a different app");
    if (typeof claims.exp !== "number" || claims.exp + skew < now) throw new Error("ID token has expired");
    if (typeof claims.nbf === "number" && claims.nbf - skew > now) throw new Error("ID token is not valid yet");
    return claims;
  }
}
