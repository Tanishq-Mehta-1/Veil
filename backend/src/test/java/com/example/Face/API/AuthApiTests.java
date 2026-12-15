package com.example.Face.API;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.OffsetDateTime;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MvcResult;

class AuthApiTests {

    private static final String EMAIL_COUNT_SQL = "SELECT COUNT(*) FROM accounts WHERE email = :email";
    private static final String ACCOUNT_INSERT_SQL = "INSERT INTO accounts(username, email, password_hash) VALUES (:username ,:email, :password)";
    private static final String PASSWORD_LOOKUP_SQL = "SELECT password_hash FROM accounts where username = :username OR email = :email";
    private static final String ACCOUNT_ID_SQL = "SELECT id FROM accounts WHERE username = :username OR email = :email";
    private static final String SESSION_INSERT_SQL = "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (:token, :account_id, :expires_at)";
    private static final String SESSION_DELETE_SQL = "DELETE FROM sessions WHERE token_hash = :tokenHash";
    private static final String SYNTHETIC_PASSWORD = "synthetic-account-pass-2026";

    private ApiTestSupport support;

    @BeforeEach
    void setUp() {
        support = new ApiTestSupport();
    }

    @AfterEach
    void tearDown() {
        support.close();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"username\":\"ab\",\"email\":\"demo@example.invalid\",\"password\":\"synthetic-pass-2026\"}",
            "{\"username\":\"synthetic_user\",\"email\":\"not-an-email\",\"password\":\"synthetic-pass-2026\"}",
            "{\"username\":\"synthetic_user\",\"email\":\"demo@example.invalid\",\"password\":\"short\"}",
            "{\"username\":\"synthetic user\",\"email\":\"demo@example.invalid\",\"password\":\"synthetic-pass-2026\"}"
    })
    void registrationRejectsInvalidUsernameEmailAndPassword(String body) throws Exception {
        support.mockMvc.perform(post("/api/auth/register")
                        .contentType("application/json")
                        .content(body))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(support.jdbcClient, support.passwordEncoder);
    }

    @Test
    void registrationRejectsPasswordsOverTheBcryptByteLimit() throws Exception {
        String multiBytePassword = "é".repeat(40);
        String body = "{\"username\":\"synthetic_user\",\"email\":\"demo@example.invalid\",\"password\":\""
                + multiBytePassword + "\"}";

        support.single(EMAIL_COUNT_SQL, Integer.class, 0);
        support.mockMvc.perform(post("/api/auth/register").contentType("application/json").content(body))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(support.passwordEncoder);
        verify(support.jdbcClient).sql(EMAIL_COUNT_SQL);
    }

    @Test
    void registrationStoresAnEncodedPassword() throws Exception {
        support.single(EMAIL_COUNT_SQL, Integer.class, 0);
        support.updateResult(ACCOUNT_INSERT_SQL, 1);
        when(support.passwordEncoder.encode(SYNTHETIC_PASSWORD)).thenReturn("{bcrypt}synthetic-hash");
        String body = "{\"username\":\"synthetic_user\",\"email\":\"demo@example.invalid\",\"password\":\""
                + SYNTHETIC_PASSWORD + "\"}";

        support.mockMvc.perform(post("/api/auth/register").contentType("application/json").content(body))
                .andExpect(status().isCreated());

        verify(support.passwordEncoder).encode(SYNTHETIC_PASSWORD);
        JdbcClient.StatementSpec insert = support.statementFor(ACCOUNT_INSERT_SQL);
        verify(insert).param("password", "{bcrypt}synthetic-hash");
        verify(insert, never()).param(eq("password"), eq(SYNTHETIC_PASSWORD));
    }

    @Test
    void duplicateEmailIsRejectedBeforePasswordEncoding() throws Exception {
        support.single(EMAIL_COUNT_SQL, Integer.class, 1);
        String body = "{\"username\":\"synthetic_user\",\"email\":\"demo@example.invalid\",\"password\":\""
                + SYNTHETIC_PASSWORD + "\"}";

        support.mockMvc.perform(post("/api/auth/register").contentType("application/json").content(body))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(support.passwordEncoder);
        verify(support.jdbcClient, never()).sql(ACCOUNT_INSERT_SQL);
    }

    @Test
    void loginIssuesOpaqueTokenAndStoresOnlyItsHash() throws Exception {
        support.single(PASSWORD_LOOKUP_SQL, String.class, "{bcrypt}synthetic-hash");
        support.single(ACCOUNT_ID_SQL, Long.class, 17L);
        support.updateResult(SESSION_INSERT_SQL, 1);
        when(support.passwordEncoder.matches(SYNTHETIC_PASSWORD, "{bcrypt}synthetic-hash")).thenReturn(true);
        String body = "{\"email\":\"demo@example.invalid\",\"password\":\"" + SYNTHETIC_PASSWORD + "\"}";
        OffsetDateTime before = OffsetDateTime.now();

        MvcResult result = support.mockMvc.perform(post("/api/auth/login")
                        .contentType("application/json")
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();

        String token = result.getResponse().getContentAsString();
        assertTrue(token.matches("[A-Za-z0-9_-]{43}"));
        verify(support.passwordEncoder).matches(SYNTHETIC_PASSWORD, "{bcrypt}synthetic-hash");
        JdbcClient.StatementSpec sessionInsert = support.statementFor(SESSION_INSERT_SQL);
        verify(sessionInsert).param("token", HashUtil.sha256(token));
        verify(sessionInsert, never()).param(eq("token"), eq(token));
        verify(sessionInsert).param("account_id", 17L);

        ArgumentCaptor<Object> expiresAt = ArgumentCaptor.forClass(Object.class);
        verify(sessionInsert).param(eq("expires_at"), expiresAt.capture());
        OffsetDateTime expiry = (OffsetDateTime) expiresAt.getValue();
        assertTrue(expiry.isAfter(before.plusMinutes(4)));
        assertTrue(expiry.isBefore(OffsetDateTime.now().plusMinutes(6)));
    }

    @Test
    void wrongPasswordReturnsGenericUnauthorizedResponseWithoutCreatingASession() throws Exception {
        support.single(PASSWORD_LOOKUP_SQL, String.class, "{bcrypt}synthetic-hash");
        when(support.passwordEncoder.matches(SYNTHETIC_PASSWORD, "{bcrypt}synthetic-hash")).thenReturn(false);
        String body = "{\"username\":\"synthetic_user\",\"password\":\"" + SYNTHETIC_PASSWORD + "\"}";

        MvcResult result = support.mockMvc.perform(post("/api/auth/login")
                        .contentType("application/json")
                        .content(body))
                .andExpect(status().isUnauthorized())
                .andReturn();

        assertEquals("invalid user credentials\n", result.getResponse().getContentAsString());
        verify(support.jdbcClient, never()).sql(SESSION_INSERT_SQL);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"password\":\"synthetic-account-pass-2026\"}",
            "{\"username\":\"synthetic_user\",\"email\":\"demo@example.invalid\",\"password\":\"synthetic-account-pass-2026\"}"
    })
    void loginRequiresExactlyOneIdentifier(String body) throws Exception {
        support.mockMvc.perform(post("/api/auth/login").contentType("application/json").content(body))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(support.jdbcClient, support.passwordEncoder);
    }

    @Test
    void logoutRevokesTheHashOfThePresentedToken() throws Exception {
        String rawToken = "synthetic-session-token-for-logout";
        support.updateResult(SESSION_DELETE_SQL, 1);

        support.mockMvc.perform(post("/api/auth/logout").principal(ApiTestSupport.tokenPrincipal(rawToken)))
                .andExpect(status().isNoContent());

        verify(support.statementFor(SESSION_DELETE_SQL)).param("tokenHash", HashUtil.sha256(rawToken));
        assertNotEquals(HashUtil.sha256(rawToken), rawToken);
    }

    @Test
    void logoutReturnsUnauthorizedWhenNoSessionWasDeleted() throws Exception {
        support.mockMvc.perform(post("/api/auth/logout")
                        .principal(ApiTestSupport.tokenPrincipal("revoked-synthetic-token")))
                .andExpect(status().isUnauthorized());
    }
}
