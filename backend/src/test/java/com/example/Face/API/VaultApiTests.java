package com.example.Face.API;

import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

import java.util.Base64;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.ObjectMapper;

class VaultApiTests {
    private static String b64(int size) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[size]);
    }

    private static String header() {
        return "{\"formatVersion\":2,\"vaultId\":\"" + b64(16) + "\",\"revision\":1,"
                + "\"passphraseWrap\":{\"algorithm\":\"xchacha20poly1305\",\"kdf\":\"argon2id-v19\","
                + "\"memoryKiB\":19456,\"iterations\":2,\"parallelism\":1,\"salt\":\"" + b64(16)
                + "\",\"nonce\":\"" + b64(24) + "\",\"ciphertext\":\"" + b64(48) + "\"},"
                + "\"recoveryWrap\":{\"algorithm\":\"xchacha20poly1305\",\"kdf\":\"hkdf-sha256\","
                + "\"salt\":\"" + b64(32) + "\",\"nonce\":\"" + b64(24)
                + "\",\"ciphertext\":\"" + b64(48) + "\"}}";
    }

    private static String record() {
        return "{\"formatVersion\":2,\"recordId\":\"" + b64(16) + "\",\"nonce\":\""
                + b64(24) + "\",\"ciphertext\":\"" + b64(16) + "\"}";
    }

    @Test
    void rejectsNonIntegerVaultFieldsBeforeDatabaseAccess() throws Exception {
        JdbcClient jdbc = mock(JdbcClient.class);
        var mvc = MockMvcBuilders.standaloneSetup(new VaultApi(jdbc, new ObjectMapper())).build();
        for (String malformed : java.util.List.of(
                header().replace("\"formatVersion\":2", "\"formatVersion\":2.5"),
                header().replace("\"revision\":1", "\"revision\":1.5"),
                header().replace("\"iterations\":2", "\"iterations\":2.5"))) {
            mvc.perform(post("/api/vault").principal(ApiTestSupport.accountPrincipal(17L))
                    .contentType("application/json").content(malformed)).andExpect(status().isBadRequest());
        }
        mvc.perform(post("/api/vault/records").param("vaultId", b64(16))
                .principal(ApiTestSupport.accountPrincipal(17L)).contentType("application/json")
                .content(record().replace("\"formatVersion\":2", "\"formatVersion\":2.5")))
                .andExpect(status().isBadRequest());
        String snapshot = "{\"snapshotVersion\":1,\"header\":" + header() + ",\"records\":[]}";
        mvc.perform(post("/api/vault/restore").param("expectedRevision", "0")
                .principal(ApiTestSupport.accountPrincipal(17L)).contentType("application/json")
                .content(snapshot.replace("\"snapshotVersion\":1", "\"snapshotVersion\":1.5")))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/vault/restore").param("expectedRevision", "0")
                .principal(ApiTestSupport.accountPrincipal(17L)).contentType("application/json").content("null"))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(jdbc);
    }

    @Test
    void validatesHeaderAndScopesCreationToPrincipal() throws Exception {
        JdbcClient jdbc = mock(JdbcClient.class);
        JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<Long> accountQuery = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.param(anyString(), any())).thenReturn(statement);
        when(statement.query(Long.class)).thenReturn(accountQuery);
        when(accountQuery.single()).thenReturn(17L);
        when(statement.update()).thenReturn(1);
        var mvc = MockMvcBuilders.standaloneSetup(new VaultApi(jdbc, new ObjectMapper())).build();
        mvc.perform(post("/api/vault").principal(ApiTestSupport.accountPrincipal(17L))
                .contentType("application/json").content(header())).andExpect(status().isCreated());
        verify(statement, atLeastOnce()).param("account", 17L);
        mvc.perform(post("/api/vault").principal(ApiTestSupport.accountPrincipal(17L))
                .contentType("application/json").content(header().replace("\"memoryKiB\":19456", "\"memoryKiB\":999999")))
                .andExpect(status().isBadRequest());
    }

    @Test
    void recordWritesRequireRevisionAndUsePrincipalAccount() throws Exception {
        JdbcClient jdbc = mock(JdbcClient.class);
        JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<Long> accountQuery = mock(JdbcClient.MappedQuerySpec.class);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<String> vaultQuery = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.param(anyString(), any())).thenReturn(statement);
        when(statement.query(Long.class)).thenReturn(accountQuery);
        when(accountQuery.single()).thenReturn(29L);
        when(statement.query(String.class)).thenReturn(vaultQuery);
        when(vaultQuery.optional()).thenReturn(Optional.of(b64(16)));
        when(statement.update()).thenReturn(0);
        var mvc = MockMvcBuilders.standaloneSetup(new VaultApi(jdbc, new ObjectMapper())).build();
        mvc.perform(post("/api/vault/records").param("vaultId", b64(16)).principal(ApiTestSupport.accountPrincipal(29L))
                .contentType("application/json").content(record())).andExpect(status().isConflict());
        verify(statement, atLeastOnce()).param("account", 29L);
        mvc.perform(put("/api/vault/records/" + b64(16)).param("vaultId", b64(16)).param("expectedRevision", "1")
                .principal(ApiTestSupport.accountPrincipal(29L)).contentType("application/json").content(record()))
                .andExpect(status().isConflict());
        verify(statement).param("expected", 1L);
    }

    @Test
    void wrapperReplacementCannotChangeRecoveryWrapper() throws Exception {
        JdbcClient jdbc = mock(JdbcClient.class);
        JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<String> query = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.param(anyString(), any())).thenReturn(statement);
        when(statement.query(String.class)).thenReturn(query);
        when(query.optional()).thenReturn(Optional.of(header()));
        var mvc = MockMvcBuilders.standaloneSetup(new VaultApi(jdbc, new ObjectMapper())).build();
        String replacement = header().replace("\"revision\":1", "\"revision\":2")
                .replace(b64(32), "B" + b64(32).substring(1));
        mvc.perform(put("/api/vault").param("expectedRevision", "1")
                .principal(ApiTestSupport.accountPrincipal(17L))
                .contentType("application/json").content(replacement)).andExpect(status().isConflict());
        verify(statement, never()).update();
    }

    @Test
    void restoreToEmptyAccountUsesAuthenticatedOwnerAndRejectsStaleRevision() throws Exception {
        JdbcClient jdbc = mock(JdbcClient.class);
        JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
        @SuppressWarnings("unchecked")
        JdbcClient.MappedQuerySpec<Long> query = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.param(anyString(), any())).thenReturn(statement);
        when(statement.query(Long.class)).thenReturn(query);
        when(query.single()).thenReturn(29L);
        when(query.optional()).thenReturn(Optional.empty());
        when(statement.update()).thenReturn(1);
        var mvc = MockMvcBuilders.standaloneSetup(new VaultApi(jdbc, new ObjectMapper())).build();
        String snapshot = "{\"snapshotVersion\":1,\"header\":" + header() + ",\"records\":["
                + record().substring(0, record().length() - 1) + ",\"revision\":1}]}";
        mvc.perform(post("/api/vault/restore").param("expectedRevision", "1")
                .principal(ApiTestSupport.accountPrincipal(29L)).contentType("application/json").content(snapshot))
                .andExpect(status().isConflict());
        mvc.perform(post("/api/vault/restore").param("expectedRevision", "0")
                .principal(ApiTestSupport.accountPrincipal(29L)).contentType("application/json").content(snapshot))
                .andExpect(status().isNoContent());
        verify(statement, atLeastOnce()).param("account", 29L);
        verify(statement).param("ciphertext", b64(16));
        mvc.perform(post("/api/vault/restore").param("expectedRevision", "0")
                .principal(ApiTestSupport.accountPrincipal(29L)).contentType("application/json")
                .content(snapshot.replace("\"snapshotVersion\":1", "\"snapshotVersion\":99")))
                .andExpect(status().isBadRequest());
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void exportReturnsAHeaderAndEncryptedRecordSnapshot() throws Exception {
        JdbcClient jdbc = mock(JdbcClient.class);
        JdbcClient.StatementSpec statement = mock(JdbcClient.StatementSpec.class);
        JdbcClient.MappedQuerySpec query = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(statement);
        when(statement.param(anyString(), any())).thenReturn(statement);
        when(statement.query(any(Class.class))).thenReturn(query);
        when(query.optional()).thenReturn(Optional.of(header()));
        when(query.list()).thenReturn(java.util.List.of());
        var mvc = MockMvcBuilders.standaloneSetup(new VaultApi(jdbc, new ObjectMapper())).build();
        mvc.perform(get("/api/vault/export").principal(ApiTestSupport.accountPrincipal(31L)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshotVersion").value(1))
                .andExpect(jsonPath("$.header.vaultId").value(b64(16)))
                .andExpect(jsonPath("$.records.length()").value(0));
    }
}
