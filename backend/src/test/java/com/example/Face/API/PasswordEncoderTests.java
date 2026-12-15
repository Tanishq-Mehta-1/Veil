package com.example.Face.API;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

class PasswordEncoderTests {

    @Test
    void configuredEncoderStoresOnlyABcryptHashAndChecksThePassword() {
        PasswordEncoder encoder = new SecurityConfig().passwordEncoder();
        String password = "synthetic-account-password";
        String encoded = encoder.encode(password);

        assertTrue(encoded.startsWith("{bcrypt}"));
        assertNotEquals(password, encoded);
        assertTrue(encoder.matches(password, encoded));
        assertFalse(encoder.matches("different-synthetic-password", encoded));
    }
}
