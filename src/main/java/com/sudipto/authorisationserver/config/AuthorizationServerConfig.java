package com.sudipto.authorisationserver.config;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

/**
 * Authorization Server Configuration (Server C)
 *
 * <p>This server acts as the OAuth 2.0 Authorization Server. It:
 * <ul>
 *   <li>Authenticates registered clients (Server A / client-server)</li>
 *   <li>Issues signed JWT access tokens using the Client Credentials grant</li>
 *   <li>Exposes a JWKS endpoint so resource servers can validate token signatures</li>
 *   <li>Embeds custom claims (audience, service name) into every access token</li>
 * </ul>
 *
 * <p>Flow: Server A → POST /oauth2/token (client_credentials) → Server C → returns JWT
 */
@Configuration
@EnableWebSecurity
public class AuthorizationServerConfig {

    /**
     * Security filter chain #1 (highest priority).
     *
     * <p>Protects all Spring Authorization Server endpoints:
     * <ul>
     *   <li>{@code POST /oauth2/token} – token issuance</li>
     *   <li>{@code GET  /oauth2/jwks}  – public key set for JWT verification</li>
     *   <li>{@code GET  /.well-known/openid-configuration} – OIDC discovery</li>
     *   <li>{@code POST /oauth2/introspect} – token introspection</li>
     *   <li>{@code POST /oauth2/revoke}     – token revocation</li>
     * </ul>
     */
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                new OAuth2AuthorizationServerConfigurer();

        http
                // Only apply this chain to the Authorization Server endpoints
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, configurer ->
                        // Enable OIDC 1.0 (Discovery + UserInfo endpoint)
                        configurer.oidc(Customizer.withDefaults())
                )
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                // Disable CSRF for the token endpoint (it uses HTTP Basic / form auth)
                .csrf(csrf -> csrf.ignoringRequestMatchers(
                        authorizationServerConfigurer.getEndpointsMatcher()
                ));

        return http.build();
    }

    /**
     * Security filter chain #2 (default catch-all).
     *
     * <p>Permits all other requests (health checks, actuator, etc.).
     * Disables CSRF for a stateless API server.
     */
    @Bean
    @Order(2)
    public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
                .csrf(csrf -> csrf.disable());
        return http.build();
    }

    /**
     * Registered client repository.
     *
     * <p>Registers <strong>client-server</strong> (Server A) as an OAuth2 client with:
     * <ul>
     *   <li>Grant type: {@code client_credentials} (machine-to-machine, no user involved)</li>
     *   <li>Authentication: HTTP Basic using client-id / client-secret</li>
     *   <li>Scopes: {@code api:read}, {@code api:write}</li>
     *   <li>Token: self-contained JWT, 30-minute lifetime</li>
     * </ul>
     *
     * <p><strong>Production note:</strong> Replace {@link InMemoryRegisteredClientRepository}
     * with a {@code JdbcRegisteredClientRepository} backed by a persistent database.
     * Never hard-code client secrets in source code; load them from a secrets manager.
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient clientServer = RegisteredClient
                .withId(UUID.randomUUID().toString())
                .clientId("client-server")
                // BCrypt-encoded version of "client-secret"
                .clientSecret("{bcrypt}" + new BCryptPasswordEncoder().encode("client-secret"))
                .clientName("Client Server (Server A)")
                // Clients authenticate via HTTP Basic (Authorization: Basic base64(id:secret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                // Client Credentials: server-to-server, no user context
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope("api:read")
                .scope("api:write")
                .tokenSettings(TokenSettings.builder()
                        // SELF_CONTAINED = JWT (the resource server validates locally)
                        .accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                        .accessTokenTimeToLive(Duration.ofMinutes(30))
                        .build())
                .clientSettings(ClientSettings.builder()
                        // No interactive consent page needed for machine-to-machine
                        .requireAuthorizationConsent(false)
                        // PKCE not required for confidential clients using client_credentials
                        .requireProofKey(false)
                        .build())
                .build();

        return new InMemoryRegisteredClientRepository(clientServer);
    }

    /**
     * JSON Web Key (JWK) source used to sign JWT access tokens with RS256.
     *
     * <p>A 2048-bit RSA key pair is generated at startup. The public key is exposed
     * via {@code GET /oauth2/jwks} so that resource servers can verify token signatures
     * without contacting the authorization server on every request.
     *
     * <p><strong>Production note:</strong> Keys generated in memory are lost on restart,
     * invalidating all previously issued tokens. In production, persist keys in a
     * hardware security module (HSM), AWS KMS, HashiCorp Vault, or a PKCS#12 keystore,
     * and implement key rotation.
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        KeyPair keyPair = generateRsaKey();
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();

        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(UUID.randomUUID().toString())
                .build();

        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    /**
     * JWT decoder used by the authorization server itself (for the OIDC UserInfo endpoint).
     *
     * <p>Replaces the removed {@code OAuth2AuthorizationServerConfiguration.jwtDecoder()} helper
     * with an equivalent direct Nimbus implementation. A {@link DefaultJWTProcessor} is wired
     * with an RS256 key selector backed by the same {@link JWKSource} that signs tokens, so the
     * authorization server can verify its own tokens (needed for the OIDC UserInfo endpoint).
     */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        var jwtProcessor = new DefaultJWTProcessor<SecurityContext>();
        jwtProcessor.setJWSKeySelector(
                new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, jwkSource)
        );
        return new NimbusJwtDecoder(jwtProcessor);
    }

    /**
     * Authorization server settings.
     *
     * <p>Sets the issuer URI to {@code http://localhost:9000}. This value is embedded
     * in every JWT as the {@code iss} claim and is also returned by the OIDC discovery
     * endpoint at {@code /.well-known/openid-configuration}.
     *
     * <p>Resource servers use this URI to auto-discover the JWKS endpoint and validate
     * the {@code iss} claim in incoming tokens.
     */
    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer("http://localhost:9000")
                .build();
    }

    /**
     * JWT token customizer – enriches access tokens with additional claims.
     *
     * <p>Beyond the standard OAuth2 / JWT claims ({@code iss}, {@code sub}, {@code iat},
     * {@code exp}, {@code scope}), the following are added to every access token:
     *
     * <table>
     *   <tr><th>Claim</th><th>Value</th><th>Purpose</th></tr>
     *   <tr><td>{@code aud}</td><td>["resource-server"]</td>
     *       <td>Audience – resource server rejects tokens not intended for it</td></tr>
     *   <tr><td>{@code service}</td><td>client-id</td>
     *       <td>Identifies which service obtained this token</td></tr>
     *   <tr><td>{@code environment}</td><td>"development"</td>
     *       <td>Allows environment-specific enforcement on the resource server</td></tr>
     *   <tr><td>{@code issued_to}</td><td>client-name</td>
     *       <td>Human-readable client name for audit logs</td></tr>
     * </table>
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
        return context -> {
            // Check by value string rather than importing OAuth2TokenType from
            // spring-security-oauth2-core, which may not be directly on the classpath
            // in Spring Boot 4 / Spring Authorization Server 2.x.
            if ("access_token".equals(context.getTokenType().getValue())) {
                context.getClaims()
                        // aud: the resource server MUST validate this matches its own ID
                        .audience(List.of("resource-server"))
                        // Custom claims for observability and audit
                        .claim("service", context.getRegisteredClient().getClientId())
                        .claim("environment", "development")
                        .claim("issued_to", context.getRegisteredClient().getClientName());
            }
        };
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    /**
     * Generates a fresh 2048-bit RSA key pair at application startup.
     */
    private static KeyPair generateRsaKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Failed to generate RSA key pair for JWT signing", e);
        }
    }
}
