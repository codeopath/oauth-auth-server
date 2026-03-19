# Authorization Server (Server C)

OAuth 2.0 Authorization Server built with **Spring Boot 3.4.2** and **Spring Authorization Server 1.4.x**. This is the trust anchor of the system — it authenticates registered clients and issues signed JWT access tokens.

---

## Role in the OAuth2 Flow

```
Client Server (A)  ──POST /oauth2/token──►  Authorization Server (C)
                   ◄──── JWT access token ──
Client Server (A)  ──GET /api/data/items──►  Resource Server (B)
                      Authorization: Bearer <jwt>
```

---

## Tech Stack

| Component | Version |
|---|---|
| Spring Boot | 3.4.2 |
| Spring Authorization Server | 1.4.x (managed by Boot BOM) |
| Java | 21 |
| Build | Gradle |

> **Why Java 21 and not 25?** Spring Boot 3.4.x uses Spring Framework 6.2.x, which bundles ASM 9.7. ASM 9.7 only supports class files up to Java 23 (major version 67). Java 25 produces class file version 69, which causes a startup crash. Java 21 is the LTS target for Spring Boot 3.x.

---

## Configuration

**`application.properties`**

| Property | Value | Description |
|---|---|---|
| `server.port` | `9000` | Port this server listens on |
| Issuer URI | `http://localhost:9000` | Embedded in every JWT as `iss` claim |

---

## Registered Clients

| Field | Value |
|---|---|
| Client ID | `client-server` |
| Client Secret | `client-secret` (BCrypt-encoded at runtime) |
| Grant Type | `client_credentials` |
| Authentication | HTTP Basic |
| Scopes | `api:read`, `api:write` |
| Token Format | Self-contained JWT (RS256) |
| Token TTL | 30 minutes |

---

## JWT Claims

Every issued access token contains:

| Claim | Value | Source |
|---|---|---|
| `iss` | `http://localhost:9000` | Authorization Server settings |
| `sub` | `client-server` | Client ID |
| `aud` | `["resource-server"]` | Token customizer |
| `scope` | `api:read api:write` | Requested scopes |
| `iat` / `exp` | Timestamps | Auto-generated |
| `service` | `client-server` | Custom — identifies the calling service |
| `environment` | `development` | Custom — for environment-specific enforcement |
| `issued_to` | `Client Server (Server A)` | Custom — human-readable client name |

---

## Exposed Endpoints

These are all provided automatically by Spring Authorization Server:

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/oauth2/token` | Issue access token (client credentials) |
| `GET` | `/oauth2/jwks` | Public RSA key set for JWT verification |
| `GET` | `/.well-known/openid-configuration` | OIDC Discovery document |
| `POST` | `/oauth2/introspect` | Token introspection |
| `POST` | `/oauth2/revoke` | Token revocation |

---

## Key Design Decisions

**RSA key pair generated at startup** — The private key signs tokens; the public key is published via `/oauth2/jwks` so resource servers can verify signatures locally without calling back to this server. Keys are in-memory only — restarting the server invalidates all previously issued tokens.

> **Production note:** Use a persistent key store (AWS KMS, HashiCorp Vault, PKCS#12) and implement key rotation. Replace `InMemoryRegisteredClientRepository` with `JdbcRegisteredClientRepository`.

**Audience claim (`aud`)** — Set to `["resource-server"]` via the token customizer. The Resource Server rejects any token that does not contain its own name in `aud`, preventing token replay across services.

---

## Running

```bash
./gradlew bootRun
```

Start this server **first** — the Resource Server and Client Server perform OIDC Discovery against `http://localhost:9000` at startup.

---

## Project Structure

```
src/main/java/com/sudipto/authorisationserver/
├── AuthorizationService.java          # Spring Boot entry point
└── config/
    └── AuthorizationServerConfig.java # All OAuth2 / security beans
```
