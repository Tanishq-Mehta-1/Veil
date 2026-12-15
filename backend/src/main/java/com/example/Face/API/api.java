package com.example.Face.API;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.PathVariable;

@RestController
@RequestMapping("/api")
public class api {

    private final PasswordEncoder passwordEncoder;
    private final JdbcClient jdbcClient;

    public api(PasswordEncoder passwordEncoder, JdbcClient jdbcClient) {
        this.passwordEncoder = passwordEncoder;
        this.jdbcClient = jdbcClient;
    }

    @GetMapping("/health")
    public Map<String, String> healthCheck() {
        return Map.of("status", "ok");
    }

    private record UserCredentialsRegister(
            @NotBlank(message = "Username required") @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters") @Pattern(regexp = "^[a-zA-Z0-9_]+$", message = "Username must only contain letters, numbers or underscores") String username,
            @NotBlank(message = "Email required") @Size(max = 255, message = "Email must not be longer than 255 characters") @Email String email,
            @NotBlank(message = "Password required") @Size(min = 8, message = "Password must be between 8 and 72 characters long") String password) {
    };

    private record UserCredentialsLogin(
            @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters") @Pattern(regexp = "^[a-zA-Z0-9_]+$", message = "Username must only contain letters, numbers or underscores") String username,
            @Size(max = 255, message = "Email must not be longer than 255 characters") @Email String email,
            @NotBlank(message = "Password required") @Size(min = 8, message = "Password must be between 8 and 72 characters long") String password) {

        @AssertTrue(message = "Either email or username must be provided (Only one at a time)")
        public boolean isIdentifierPresent() {
            boolean hasUsername = username != null && !username.isBlank();
            boolean hasEmail = email != null && !email.isBlank();
            return hasUsername ^ hasEmail;
        }
    };

    private record RecordPost(
            @NotBlank(message = "no record provided") String ciphertextBase64,
            @NotBlank(message = "no nonce provided") String nonceBase64,
            @Min(value = 1, message = "formatVersion must be at least 1") short formatVersion) {
    }

    private record RecordDetails(
            Long recordId, String ciphertextBase64, String nonceBase64, Short formatVersion, OffsetDateTime createdAt) {
    }

    private record VaultSettings(
            @Size(max = 32, message = "algorithm name must not exceed 32 characters") @NotBlank String kdfAlgorithm,
            @NotBlank String kdfSaltBase64,
            @NotNull Long kdfOpslimit,
            @NotNull Long kdfMemlimitBytes,
            @NotBlank String verifierCiphertextBase64,
            @NotBlank String verifierNonceBase64,
            @NotNull short verifierFormatVersion) {
    }

    @PostMapping("/auth/register")
    public ResponseEntity<String> register(@Valid @RequestBody UserCredentialsRegister entity) {

        // check if the email already exists
        String checkSql = "SELECT COUNT(*) FROM accounts WHERE email = :email";
        Integer count = jdbcClient.sql(checkSql).param("email", entity.email()).query(Integer.class).single();
        if (count != null && count > 0) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Email already exists!\n");
        }

        if (entity.password().getBytes(StandardCharsets.UTF_8).length > 72) {
            return ResponseEntity.badRequest().body("Password is too long.\n");
        }

        String hashedPassword = passwordEncoder.encode(entity.password());
        String sql = "INSERT INTO accounts(username, email, password_hash) VALUES (:username ,:email, :password)";

        try {
            jdbcClient.sql(sql)
                    .param("username", entity.username())
                    .param("email", entity.email())
                    .param("password", hashedPassword).update();
        } catch (Exception exception) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Something went wrong!\n");
        }

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(String.format("Account created with username: %s, email: %s\n", entity.username(),
                        entity.email()));
    }

    @PostMapping("/auth/login")
    public ResponseEntity<String> login(@Valid @RequestBody UserCredentialsLogin entity) {

        final int TOKEN_EXPIRE_MIN = 5;

        // fetch password
        String hashed_password;
        try {
            hashed_password = jdbcClient
                    .sql("SELECT password_hash FROM accounts where username = :username OR email = :email")
                    .param("username", entity.username())
                    .param("email", entity.email()).query(String.class).single();

        } catch (Exception exception) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("invalid user credentials\n");
        }

        if (passwordEncoder.matches(entity.password(), hashed_password)) {

            // fetch account id
            long user_account;
            try {
                user_account = jdbcClient
                        .sql("SELECT id FROM accounts WHERE username = :username OR email = :email")
                        .param("username", entity.username())
                        .param("email", entity.email())
                        .query(Long.class).single();
            } catch (Exception exception) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("invalid user credentials\n");
            }

            // generate bearer token
            byte[] bytes = new byte[32];
            new SecureRandom().nextBytes(bytes);
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

            String tokenHash = HashUtil.sha256(token);

            jdbcClient.sql(
                    "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (:token, :account_id, :expires_at)")
                    .param("token", tokenHash)
                    .param("account_id", user_account)
                    .param("expires_at", OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(TOKEN_EXPIRE_MIN))
                    .update();

            return ResponseEntity.status(HttpStatus.OK).body(token);
        }

        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("invalid user credentials\n");

    }

    @PostMapping("/auth/logout")
    public ResponseEntity<String> logout(BearerTokenAuthentication tokenAuthentication) {

        String token = tokenAuthentication.getToken().getTokenValue();

        // check against session, terminate the same
        String tokenHash = HashUtil.sha256(token);

        int numDeleted = jdbcClient.sql("DELETE FROM sessions WHERE token_hash = :tokenHash")
                .param("tokenHash", tokenHash).update();
        if (numDeleted != 1) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("missing or invalid token\n");
        }

        return ResponseEntity.noContent().build();
    }

    @PostMapping("/records")
    public ResponseEntity<String> postRecords(@Valid @RequestBody RecordPost entity,
            BearerTokenAuthentication authentication) {

        // fetch the account id
        Long accountId = (Long) authentication.getTokenAttributes().get("account_id");

        jdbcClient
                .sql("INSERT INTO records (account_id, ciphertext_base64, nonce_base64, format_version) VALUES (:accountId, :ciphertextBase64, :nonceBase64, :formatVersion)")
                .param("accountId", accountId)
                .param("ciphertextBase64", entity.ciphertextBase64())
                .param("nonceBase64", entity.nonceBase64())
                .param("formatVersion", entity.formatVersion())
                .update();

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(String.format("created the record for account: %d\n", accountId));
    }

    @GetMapping("/records")
    public ResponseEntity<List<RecordDetails>> getRecords(BearerTokenAuthentication authentication) {

        Long accountId = (Long) authentication.getTokenAttributes().get("account_id");

        List<RecordDetails> recordDetails = jdbcClient
                .sql("SELECT record_id, ciphertext_base64, nonce_base64, format_version, created_at FROM records WHERE account_id = :accountId")
                .param("accountId", accountId)
                .query(RecordDetails.class)
                .list();

        return ResponseEntity.ok(recordDetails);
    }

    @PutMapping("records/{recordId}")
    public ResponseEntity<String> updateRecords(@PathVariable Long recordId, BearerTokenAuthentication authentication,
            @Valid @RequestBody RecordPost entity) {

        Long accountId = (Long) authentication.getTokenAttributes().get("account_id");

        // update
        int updated = jdbcClient
                .sql("UPDATE records SET ciphertext_base64 = :ciphertext, nonce_base64 = :nonce, format_version = :format WHERE record_id = :recordId AND account_id = :accountId")
                .param("ciphertext", entity.ciphertextBase64())
                .param("nonce", entity.nonceBase64())
                .param("format", entity.formatVersion())
                .param("recordId", recordId)
                .param("accountId", accountId).update();

        if (updated != 1) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("record not found");
        }

        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("records/{recordId}")
    public ResponseEntity<String> deleteRecords(@PathVariable Long recordId, BearerTokenAuthentication authentication) {

        Long accountId = (Long) authentication.getTokenAttributes().get("account_id");

        // update
        int deleted = jdbcClient
                .sql("DELETE FROM records WHERE account_id = :accountId AND record_id = :recordId")
                .param("recordId", recordId)
                .param("accountId", accountId).update();

        if (deleted != 1) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("record not found");
        }

        return ResponseEntity.noContent().build();
    }

    @GetMapping("vault-settings")
    public ResponseEntity<VaultSettings> getVaultSettings(BearerTokenAuthentication authentication) {

        Long account_id = (Long) authentication.getTokenAttributes().get("account_id");

        Optional<VaultSettings> fetched = jdbcClient
                .sql("SELECT kdf_algorithm, kdf_salt_base64, kdf_opslimit, kdf_memlimit_bytes, verifier_ciphertext_base64, verifier_nonce_base64, verifier_format_version FROM vault_settings WHERE account_id = :account_id")
                .param("account_id", account_id)
                .query(VaultSettings.class)
                .optional();

        if (fetched.isEmpty())
            return ResponseEntity.notFound().build();

        return ResponseEntity.ok(fetched.get());
    }

    @PostMapping("vault-settings")
    public ResponseEntity<String> postVaultSettings(@Valid @RequestBody VaultSettings vault,
            BearerTokenAuthentication authentication) {

        // decode SaltBase64 to bytes
        byte[] saltBytes;
        try {
            saltBytes = Base64.getDecoder().decode(vault.kdfSaltBase64());
        } catch (IllegalArgumentException exception) {
            return ResponseEntity.badRequest().body("invalid vault settings");
        }

        byte[] verifierCiphertextBytes;
        byte[] verifierNonceBytes;
        try {
            verifierCiphertextBytes = Base64.getDecoder().decode(vault.verifierCiphertextBase64());
            verifierNonceBytes = Base64.getDecoder().decode(vault.verifierNonceBase64());
        } catch (IllegalArgumentException exception) {
            return ResponseEntity.badRequest().body("invalid vault settings");
        }

        if (!vault.kdfAlgorithm().equals("argon2id-v19")
                || saltBytes.length != 16
                || vault.kdfOpslimit() != 2
                || vault.kdfMemlimitBytes() != 19922944
                || verifierCiphertextBytes.length < 16
                || verifierNonceBytes.length != 24
                || vault.verifierFormatVersion != 1) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("invalid vault settings");
        }

        Long account_id = (Long) authentication.getTokenAttributes().get("account_id");

        // insert settings
        int updated = jdbcClient
                .sql("INSERT INTO vault_settings(account_id, kdf_algorithm, kdf_salt_base64, kdf_opslimit, kdf_memlimit_bytes, verifier_ciphertext_base64, verifier_nonce_base64, verifier_format_version) VALUES (:account_id, :kdf_algorithm, :kdf_salt_base64, :kdf_opslimit, :kdf_memlimit_bytes, :verifier_ciphertext, :verifier_nonce, :verifier_format) ON CONFLICT (account_id) DO NOTHING")
                .param("account_id", account_id)
                .param("kdf_algorithm", vault.kdfAlgorithm())
                .param("kdf_salt_base64", vault.kdfSaltBase64())
                .param("kdf_opslimit", vault.kdfOpslimit())
                .param("kdf_memlimit_bytes", vault.kdfMemlimitBytes())
                .param("verifier_ciphertext", vault.verifierCiphertextBase64())
                .param("verifier_nonce", vault.verifierNonceBase64())
                .param("verifier_format", vault.verifierFormatVersion())
                .update();

        if (updated == 1)
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(String.format("vault settings created for %d\n", account_id));

        return ResponseEntity.status(HttpStatus.CONFLICT).body("vault settings already exist");
    }

}
