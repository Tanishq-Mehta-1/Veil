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

}
