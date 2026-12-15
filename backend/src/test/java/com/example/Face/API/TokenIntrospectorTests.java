package com.example.Face.API;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.OffsetDateTime;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;

class TokenIntrospectorTests {

    private static final String SESSION_QUERY = "SELECT account_id, created_at, expires_at FROM sessions WHERE token_hash = :hashed_token";
    private static final String SYNTHETIC_TOKEN = "synthetic-bearer-token-for-introspection";

    private final JdbcClient jdbcClient = mock(JdbcClient.class);
    private final JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
    private final JdbcClient.MappedQuerySpec<TokenIntrospector.SessionDetails> query = mock(JdbcClient.MappedQuerySpec.class);
    private TokenIntrospector introspector;

    @BeforeEach
    void setUp() {
        when(jdbcClient.sql(SESSION_QUERY)).thenReturn(statement);
        when(statement.param(eq("hashed_token"), eq(HashUtil.sha256(SYNTHETIC_TOKEN)))).thenReturn(statement);
        when(statement.query(TokenIntrospector.SessionDetails.class)).thenReturn(query);
        introspector = new TokenIntrospector(jdbcClient);
    }

    @Test
    void validTokenProducesAnAccountPrincipalAndQueriesByHash() {
        when(query.optional()).thenReturn(Optional.of(new TokenIntrospector.SessionDetails(
                53L, OffsetDateTime.now().plusMinutes(2))));

        OAuth2AuthenticatedPrincipal principal = introspector.introspect(SYNTHETIC_TOKEN);

        assertEquals("53", principal.getName());
        assertEquals(Long.valueOf(53L), principal.getAttribute("account_id"));
        verify(statement).param("hashed_token", HashUtil.sha256(SYNTHETIC_TOKEN));
    }

    @Test
    void missingTokenIsRejected() {
        when(query.optional()).thenReturn(Optional.empty());

        assertThrows(BadOpaqueTokenException.class, () -> introspector.introspect(SYNTHETIC_TOKEN));
        verify(statement).param("hashed_token", HashUtil.sha256(SYNTHETIC_TOKEN));
    }

    @Test
    void expiredTokenIsRejected() {
        when(query.optional()).thenReturn(Optional.of(new TokenIntrospector.SessionDetails(
                53L, OffsetDateTime.now().minusSeconds(1))));

        assertThrows(BadOpaqueTokenException.class, () -> introspector.introspect(SYNTHETIC_TOKEN));
    }
}
