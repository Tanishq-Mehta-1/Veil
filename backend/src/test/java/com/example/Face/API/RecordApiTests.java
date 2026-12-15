package com.example.Face.API;

import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RecordApiTests {

    private static final String RECORD_INSERT_SQL = "INSERT INTO records (account_id, ciphertext_base64, nonce_base64, format_version) VALUES (:accountId, :ciphertextBase64, :nonceBase64, :formatVersion)";
    private static final String RECORD_LIST_SQL = "SELECT record_id, ciphertext_base64, nonce_base64, format_version, created_at FROM records WHERE account_id = :accountId";
    private static final String RECORD_UPDATE_SQL = "UPDATE records SET ciphertext_base64 = :ciphertext, nonce_base64 = :nonce, format_version = :format WHERE record_id = :recordId AND account_id = :accountId";
    private static final String RECORD_DELETE_SQL = "DELETE FROM records WHERE account_id = :accountId AND record_id = :recordId";
    private static final String VALID_RECORD = "{\"ciphertextBase64\":\"Y2lwaGVydGV4dA==\",\"nonceBase64\":\"bm9uY2U=\",\"formatVersion\":1}";

    private ApiTestSupport support;

    @BeforeEach
    void setUp() {
        support = new ApiTestSupport();
        support.emptyListForAnyType(RECORD_LIST_SQL);
    }

    @AfterEach
    void tearDown() {
        support.close();
    }

    @Test
    void healthEndpointReturnsOk() throws Exception {
        support.mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"ciphertextBase64\":\" \",\"nonceBase64\":\"bm9uY2U=\",\"formatVersion\":1}",
            "{\"ciphertextBase64\":\"Y2lwaGVydGV4dA==\",\"nonceBase64\":\"\",\"formatVersion\":1}",
            "{\"ciphertextBase64\":\"Y2lwaGVydGV4dA==\",\"nonceBase64\":\"bm9uY2U=\",\"formatVersion\":0}"
    })
    void rejectsBlankEnvelopeFieldsAndNonPositiveFormatVersion(String requestBody) throws Exception {
        support.mockMvc.perform(post("/api/records")
                        .principal(ApiTestSupport.accountPrincipal(17L))
                        .contentType("application/json")
                        .content(requestBody))
                .andExpect(status().isBadRequest());
    }

    @Test
    void recordCreationUsesAccountFromAuthenticatedPrincipal() throws Exception {
        support.updateResult(RECORD_INSERT_SQL, 1);
        support.mockMvc.perform(post("/api/records")
                        .principal(ApiTestSupport.accountPrincipal(17L))
                        .contentType("application/json")
                        .content(VALID_RECORD))
                .andExpect(status().isCreated());

        verify(support.jdbcClient).sql(argThat(sql -> sql.contains("INSERT INTO records (account_id")));
        var insert = support.statementFor(RECORD_INSERT_SQL);
        verify(insert).param("accountId", 17L);
        verify(insert).param("ciphertextBase64", "Y2lwaGVydGV4dA==");
        verify(insert).param("nonceBase64", "bm9uY2U=");
        verify(insert).param(eq("formatVersion"), eq((short) 1));
    }

    @Test
    void recordListingScopesTheQueryToTheAuthenticatedAccount() throws Exception {
        support.mockMvc.perform(get("/api/records").principal(ApiTestSupport.accountPrincipal(29L)))
                .andExpect(status().isOk());

        verify(support.jdbcClient).sql(argThat(sql -> sql.contains("FROM records WHERE account_id = :accountId")));
        verify(support.statementFor(RECORD_LIST_SQL)).param("accountId", 29L);
    }

    @Test
    void updateForAnotherAccountReturnsNotFoundAndScopesTheUpdate() throws Exception {
        support.mockMvc.perform(put("/api/records/81")
                        .principal(ApiTestSupport.accountPrincipal(29L))
                        .contentType("application/json")
                        .content(VALID_RECORD))
                .andExpect(status().isNotFound());

        verify(support.jdbcClient).sql(argThat(sql -> sql.contains("record_id = :recordId AND account_id = :accountId")));
        verify(support.statementFor(RECORD_UPDATE_SQL)).param("recordId", 81L);
        verify(support.statementFor(RECORD_UPDATE_SQL)).param("accountId", 29L);
    }

    @Test
    void updateForTheOwningAccountReturnsNoContent() throws Exception {
        support.updateResult(RECORD_UPDATE_SQL, 1);
        support.mockMvc.perform(put("/api/records/81")
                        .principal(ApiTestSupport.accountPrincipal(29L))
                        .contentType("application/json")
                        .content(VALID_RECORD))
                .andExpect(status().isNoContent());
    }

    @Test
    void deleteForAnotherAccountReturnsNotFoundAndScopesTheDelete() throws Exception {
        support.mockMvc.perform(delete("/api/records/81").principal(ApiTestSupport.accountPrincipal(29L)))
                .andExpect(status().isNotFound());

        verify(support.jdbcClient).sql(argThat(sql -> sql.contains("account_id = :accountId AND record_id = :recordId")));
        verify(support.statementFor(RECORD_DELETE_SQL)).param("recordId", 81L);
        verify(support.statementFor(RECORD_DELETE_SQL)).param("accountId", 29L);
    }

    @Test
    void deleteForTheOwningAccountReturnsNoContent() throws Exception {
        support.updateResult(RECORD_DELETE_SQL, 1);
        support.mockMvc.perform(delete("/api/records/81").principal(ApiTestSupport.accountPrincipal(29L)))
                .andExpect(status().isNoContent());
    }
}
