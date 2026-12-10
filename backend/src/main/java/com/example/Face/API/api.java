package com.example.Face.API;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

@RestController
@RequestMapping("/api")
public class api {

    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;

    public api(PasswordEncoder passwordEncoder, JdbcTemplate jdbcTemplate) {
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/health")
    public Map<String, String> healthCheck() {
        return Map.of("status", "ok");
    }

    private record UserCredentials(
            @NotBlank(message = "Username required") @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters") @Pattern(regexp = "^[a-zA-Z0-9_]+$", message = "Username must only contain letters, numbers or underscores") String username,
            @NotBlank(message = "Email required") @Size(max = 255, message = "Email must not be longer than 255 characters") @Email String email,
            @NotBlank(message = "Password required") @Size(min = 8, message = "Password must be between 8 and 72 characters long") String password) {
    };

    @PostMapping("/auth/register")
    public ResponseEntity<String> register(@Valid @RequestBody UserCredentials entity) {
        // check if the email already exists
        String checkSql = "SELECT COUNT(*) FROM accounts WHERE email = ?";
        Integer count = jdbcTemplate.queryForObject(checkSql, Integer.class, entity.email());
        if (count != null && count > 0) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Email already exists!");
        }

        if (entity.password().getBytes(StandardCharsets.UTF_8).length > 72) {
            return ResponseEntity.badRequest().body("Password is too long.");
        }

        String hashedPassword = passwordEncoder.encode(entity.password());
        String sql = "INSERT INTO accounts(username, email, password_hash) VALUES (? ,?, ?)";

        try {
            jdbcTemplate.update(sql, entity.username(), entity.email(), hashedPassword);
        } catch (Exception exception) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Something went wrong!");
        }

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(String.format("Account created with username: %s, email: %s", entity.username(), entity.email()));
    }

}
