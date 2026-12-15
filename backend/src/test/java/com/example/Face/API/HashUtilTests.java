package com.example.Face.API;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class HashUtilTests {

    @Test
    void sha256ReturnsTheStandardLowercaseHexDigest() {
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
                HashUtil.sha256("hello"));
    }
}
