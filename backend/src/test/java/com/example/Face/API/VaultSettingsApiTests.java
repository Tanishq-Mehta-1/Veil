package com.example.Face.API;

import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Base64;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

class VaultSettingsApiTests {

    private static final String SETTINGS_GET_SQL = "SELECT kdf_algorithm, kdf_salt_base64, kdf_opslimit, kdf_memlimit_bytes, verifier_ciphertext_base64, verifier_nonce_base64, verifier_format_version FROM vault_settings WHERE account_id = :account_id";
    private static final String SETTINGS_INSERT_SQL = "INSERT INTO vault_settings(account_id, kdf_algorithm, kdf_salt_base64, kdf_opslimit, kdf_memlimit_bytes, verifier_ciphertext_base64, verifier_nonce_base64, verifier_format_version) VALUES (:account_id, :kdf_algorithm, :kdf_salt_base64, :kdf_opslimit, :kdf_memlimit_bytes, :verifier_ciphertext, :verifier_nonce, :verifier_format) ON CONFLICT (account_id) DO NOTHING";
    private static final String VALID_ALGORITHM = "argon2id-v19";
    private static final String VALID_SALT = Base64.getEncoder().encodeToString(new byte[16]);
    private static final String VALID_CIPHERTEXT = Base64.getEncoder().encodeToString(new byte[16]);
    private static final String VALID_NONCE = Base64.getEncoder().encodeToString(new byte[24]);

    private ApiTestSupport support;

    @BeforeEach
    void setUp() {
        support = new ApiTestSupport();
    }

    @AfterEach
    void tearDown() {
        support.close();
    }

    @Test
    void createsSettingsForTheAuthenticatedAccountAndPreservesTheOpaqueVerifier() throws Exception {
        support.updateResult(SETTINGS_INSERT_SQL, 1);

        support.mockMvc.perform(postSettings(validSettings()))
                .andExpect(status().isCreated());

        verify(support.jdbcClient).sql(argThat(sql -> sql.contains("INSERT INTO vault_settings(account_id")));
        var insert = support.statementFor(SETTINGS_INSERT_SQL);
        verify(insert).param("account_id", 37L);
        verify(insert).param("verifier_ciphertext", VALID_CIPHERTEXT);
        verify(insert).param("verifier_nonce", VALID_NONCE);
    }

    @Test
    void duplicateVaultSettingsReturnConflict() throws Exception {
        support.mockMvc.perform(postSettings(validSettings()))
                .andExpect(status().isConflict());

        verify(support.statementFor(SETTINGS_INSERT_SQL)).param("account_id", 37L);
    }

    @ParameterizedTest
    @MethodSource("invalidSettings")
    void rejectsInvalidVaultSettingsBeforeDatabaseWrite(String requestBody) throws Exception {
        support.mockMvc.perform(postSettings(requestBody))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(support.jdbcClient);
    }

    @Test
    void missingVaultSettingsReturnsNotFoundForOnlyTheAuthenticatedAccount() throws Exception {
        support.emptyOptionalForAnyType(SETTINGS_GET_SQL);

        support.mockMvc.perform(get("/api/vault-settings").principal(ApiTestSupport.accountPrincipal(37L)))
                .andExpect(status().isNotFound());

        verify(support.jdbcClient).sql(argThat(sql -> sql.contains("FROM vault_settings WHERE account_id = :account_id")));
        verify(support.statementFor(SETTINGS_GET_SQL)).param("account_id", 37L);
    }

    private MockHttpServletRequestBuilder postSettings(String body) {
        return post("/api/vault-settings")
                .principal(ApiTestSupport.accountPrincipal(37L))
                .contentType("application/json")
                .content(body);
    }

    private static String validSettings() {
        return settings(VALID_ALGORITHM, VALID_SALT, 2, 19922944, VALID_CIPHERTEXT, VALID_NONCE, 1);
    }

    private static String settings(String algorithm, String salt, int opslimit, long memlimit,
            String ciphertext, String nonce, int formatVersion) {
        return "{\"kdfAlgorithm\":\"" + algorithm + "\",\"kdfSaltBase64\":\"" + salt
                + "\",\"kdfOpslimit\":" + opslimit + ",\"kdfMemlimitBytes\":" + memlimit
                + ",\"verifierCiphertextBase64\":\"" + ciphertext + "\",\"verifierNonceBase64\":\""
                + nonce + "\",\"verifierFormatVersion\":" + formatVersion + "}";
    }

    private static Stream<String> invalidSettings() {
        return Stream.of(
                settings("scrypt", VALID_SALT, 2, 19922944, VALID_CIPHERTEXT, VALID_NONCE, 1),
                settings(VALID_ALGORITHM, "%%%", 2, 19922944, VALID_CIPHERTEXT, VALID_NONCE, 1),
                settings(VALID_ALGORITHM, Base64.getEncoder().encodeToString(new byte[15]), 2, 19922944,
                        VALID_CIPHERTEXT, VALID_NONCE, 1),
                settings(VALID_ALGORITHM, VALID_SALT, 3, 19922944, VALID_CIPHERTEXT, VALID_NONCE, 1),
                settings(VALID_ALGORITHM, VALID_SALT, 2, 19922943, VALID_CIPHERTEXT, VALID_NONCE, 1),
                settings(VALID_ALGORITHM, VALID_SALT, 2, 19922944,
                        Base64.getEncoder().encodeToString(new byte[15]), VALID_NONCE, 1),
                settings(VALID_ALGORITHM, VALID_SALT, 2, 19922944, "%%%", VALID_NONCE, 1),
                settings(VALID_ALGORITHM, VALID_SALT, 2, 19922944, VALID_CIPHERTEXT,
                        Base64.getEncoder().encodeToString(new byte[23]), 1),
                settings(VALID_ALGORITHM, VALID_SALT, 2, 19922944, VALID_CIPHERTEXT, VALID_NONCE, 2),
                "{\"kdfAlgorithm\":\"\",\"kdfSaltBase64\":\"" + VALID_SALT
                        + "\",\"kdfOpslimit\":2,\"kdfMemlimitBytes\":19922944,\"verifierCiphertextBase64\":\""
                        + VALID_CIPHERTEXT + "\",\"verifierNonceBase64\":\"" + VALID_NONCE
                        + "\",\"verifierFormatVersion\":1}");
    }
}
