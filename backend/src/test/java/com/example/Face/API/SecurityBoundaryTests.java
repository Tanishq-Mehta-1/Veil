package com.example.Face.API;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.validation.beanvalidation.LocalValidatorFactoryBean;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

class SecurityBoundaryTests {

    private AnnotationConfigWebApplicationContext context;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(TestSecurityConfiguration.class);
        context.refresh();
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity())
                .build();
    }

    @AfterEach
    void tearDown() {
        context.close();
    }

    @Test
    void healthAndRegistrationArePublic() throws Exception {
        mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/auth/register")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void recordAndLogoutRoutesRequireBearerAuthentication() throws Exception {
        mockMvc.perform(get("/api/vault/records"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/logout"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void validOpaqueBearerAuthenticationPassesTheRecordRouteGate() throws Exception {
        mockMvc.perform(post("/api/vault/records")
                        .with(opaqueToken().attributes(attributes -> attributes.put("account_id", 47L)))
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void corsConfigurationAllowsOnlyTheSelectedExtensionOrigin() {
        String origin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var request = new org.springframework.mock.web.MockHttpServletRequest("GET", "/api/vault");
        var config = SecurityConfig.corsSource(origin).getCorsConfiguration(request);
        assertNotNull(config);
        assertEquals(origin, config.checkOrigin(origin));
        assertNull(config.checkOrigin("chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        assertThrows(IllegalArgumentException.class, () -> SecurityConfig.corsSource("*"));
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @EnableWebSecurity
    @Import(SecurityConfig.class)
    static class TestSecurityConfiguration {

        @Bean
        JdbcClient jdbcClient() {
            return org.mockito.Mockito.mock(JdbcClient.class);
        }

        @Bean
        TokenIntrospector tokenIntrospector(JdbcClient jdbcClient) {
            return new TokenIntrospector(jdbcClient);
        }

        @Bean
        api apiController(org.springframework.security.crypto.password.PasswordEncoder passwordEncoder,
                JdbcClient jdbcClient) {
            return new api(passwordEncoder, jdbcClient);
        }

        @Bean
        VaultApi vaultController(JdbcClient jdbcClient, tools.jackson.databind.ObjectMapper json) {
            return new VaultApi(jdbcClient, json);
        }

        @Bean
        tools.jackson.databind.ObjectMapper objectMapper() {
            return new tools.jackson.databind.ObjectMapper();
        }

        @Bean
        LocalValidatorFactoryBean validator() {
            return new LocalValidatorFactoryBean();
        }
    }
}
