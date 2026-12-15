package com.example.Face.API;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.validation.beanvalidation.LocalValidatorFactoryBean;

final class ApiTestSupport implements AutoCloseable {

    final JdbcClient jdbcClient = mock(JdbcClient.class);
    final PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
    final LocalValidatorFactoryBean validator = new LocalValidatorFactoryBean();
    final MockMvc mockMvc;
    private final Map<String, JdbcClient.StatementSpec> statements = new HashMap<>();

    ApiTestSupport() {
        validator.afterPropertiesSet();
        when(jdbcClient.sql(anyString())).thenAnswer(invocation -> statementFor(invocation.getArgument(0)));
        mockMvc = MockMvcBuilders.standaloneSetup(new api(passwordEncoder, jdbcClient))
                .setValidator(validator)
                .build();
    }

    JdbcClient.StatementSpec statementFor(String sql) {
        return statements.computeIfAbsent(sql, ignored -> {
            JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
            when(statement.param(anyString(), nullable(Object.class))).thenReturn(statement);
            when(statement.update()).thenReturn(0);
            return statement;
        });
    }

    <T> void single(String sql, Class<T> resultType, T result) {
        JdbcClient.MappedQuerySpec<T> query = queryFor(sql, resultType);
        when(query.single()).thenReturn(result);
    }

    <T> void optional(String sql, Class<T> resultType, Optional<T> result) {
        JdbcClient.MappedQuerySpec<T> query = queryFor(sql, resultType);
        when(query.optional()).thenReturn(result);
    }

    void emptyOptionalForAnyType(String sql) {
        JdbcClient.MappedQuerySpec<Object> query = mock(JdbcClient.MappedQuerySpec.class);
        JdbcClient.StatementSpec statement = statementFor(sql);
        doReturn(query).when(statement).query(any(Class.class));
        when(query.optional()).thenReturn(Optional.empty());
    }

    void emptyListForAnyType(String sql) {
        JdbcClient.MappedQuerySpec<Object> query = mock(JdbcClient.MappedQuerySpec.class);
        JdbcClient.StatementSpec statement = statementFor(sql);
        doReturn(query).when(statement).query(any(Class.class));
        when(query.list()).thenReturn(List.of());
    }

    void updateResult(String sql, int count) {
        when(statementFor(sql).update()).thenReturn(count);
    }

    private <T> JdbcClient.MappedQuerySpec<T> queryFor(String sql, Class<T> resultType) {
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<T> query = mock(JdbcClient.MappedQuerySpec.class);
        JdbcClient.StatementSpec statement = statementFor(sql);
        doReturn(query).when(statement).query(resultType);
        return query;
    }

    static BearerTokenAuthentication accountPrincipal(long accountId) {
        BearerTokenAuthentication authentication = mock(BearerTokenAuthentication.class);
        when(authentication.getTokenAttributes()).thenReturn(Map.of("account_id", accountId));
        return authentication;
    }

    static BearerTokenAuthentication tokenPrincipal(String tokenValue) {
        OAuth2AccessToken token = mock(OAuth2AccessToken.class);
        when(token.getTokenValue()).thenReturn(tokenValue);
        BearerTokenAuthentication authentication = mock(BearerTokenAuthentication.class);
        when(authentication.getToken()).thenReturn(token);
        return authentication;
    }

    @Override
    public void close() {
        validator.close();
    }
}
