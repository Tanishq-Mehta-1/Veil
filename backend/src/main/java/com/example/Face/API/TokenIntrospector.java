package com.example.Face.API;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.stereotype.Component;

@Component
public class TokenIntrospector implements OpaqueTokenIntrospector {

    private final JdbcClient jdbcClient;

    public TokenIntrospector(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    public record SessionDetails(Long accountId, Instant createdAt, Instant expiresAt) {
    }

    @Override
    public OAuth2AuthenticatedPrincipal introspect(String token) {

        // hash the token
        String hashed_token = HashUtil.sha256(token);

        // search in db, if exists check time and then return details
        Optional<SessionDetails> sessionOpt = jdbcClient
                .sql("SELECT account_id, created_at, expires_at FROM sessions WHERE token_hash = :hashed_token")
                .param("hashed_token", hashed_token)
                .query(SessionDetails.class)
                .optional();

        if (sessionOpt.isEmpty()) {
            throw new OAuth2IntrospectionException("Invalid token");
        }

        SessionDetails session = sessionOpt.get();
        if (Instant.now().isAfter(session.expiresAt())) {
            throw new OAuth2IntrospectionException("Token has expired");
        }
        String accountIdStr = String.valueOf(session.accountId());
        return new DefaultOAuth2AuthenticatedPrincipal(
                accountIdStr,
                Map.of("account_id", session.accountId()), // Must be non-empty
                List.of(new SimpleGrantedAuthority("ROLE_USER")));

    }
}