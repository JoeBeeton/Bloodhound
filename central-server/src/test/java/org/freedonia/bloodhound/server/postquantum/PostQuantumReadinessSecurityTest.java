package org.freedonia.bloodhound.server.postquantum;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.Filter;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.freedonia.bloodhound.server.apikey.ApiKeyRateLimiter;
import org.freedonia.bloodhound.server.apikey.ApiKeyRepository;
import org.freedonia.bloodhound.server.auth.CustomUserDetailsService;
import org.freedonia.bloodhound.server.auth.JwtService;
import org.freedonia.bloodhound.server.auth.WorkerCredentialRepository;
import org.freedonia.bloodhound.server.auth.sso.SamlAuthenticationSuccessHandler;
import org.freedonia.bloodhound.server.config.SecurityConfig;
import org.freedonia.bloodhound.server.orgs.User;
import org.freedonia.bloodhound.server.orgs.UserRepository;
import org.freedonia.bloodhound.server.scim.ScimTokenRateLimiter;
import org.freedonia.bloodhound.server.scim.ScimTokenRepository;
import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * The endpoint behind the real {@link SecurityConfig} filter chain (only the collaborators it
 * needs are mocked), for what a plain controller unit test cannot show: a request without valid
 * credentials never reaches the controller, and an authenticated user from another organization
 * gets exactly the response an unknown id gets.
 */
class PostQuantumReadinessSecurityTest {

    private static final JwtService jwtService = mock(JwtService.class);
    private static final UserRepository userRepository = mock(UserRepository.class);
    private static final TargetRepository targetRepository = mock(TargetRepository.class);
    private static final PostQuantumStatusRepository statusRepository = mock(PostQuantumStatusRepository.class);

    private final UUID orgId = UUID.randomUUID();
    private final UUID otherOrgId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final UUID ownTarget = UUID.randomUUID();
    private final UUID otherOrgsTarget = UUID.randomUUID();

    private AnnotationConfigWebApplicationContext context;
    private MockMvc mvc;

    @Configuration
    @EnableWebMvc
    @EnableWebSecurity
    @Import({SecurityConfig.class, PostQuantumReadinessController.class})
    static class TestConfig {
        @Bean JwtService jwtService() { return jwtService; }
        @Bean UserRepository userRepository() { return userRepository; }
        @Bean TargetRepository targetRepository() { return targetRepository; }
        @Bean PostQuantumStatusRepository postQuantumStatusRepository() { return statusRepository; }
        @Bean WorkerCredentialRepository workerCredentialRepository() { return mock(WorkerCredentialRepository.class); }
        @Bean ScimTokenRepository scimTokenRepository() { return mock(ScimTokenRepository.class); }
        @Bean ScimTokenRateLimiter scimTokenRateLimiter() { return mock(ScimTokenRateLimiter.class); }
        @Bean ApiKeyRepository apiKeyRepository() { return mock(ApiKeyRepository.class); }
        @Bean ApiKeyRateLimiter apiKeyRateLimiter() { return mock(ApiKeyRateLimiter.class); }
        @Bean CustomUserDetailsService customUserDetailsService() { return mock(CustomUserDetailsService.class); }
        @Bean RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
            return mock(RelyingPartyRegistrationRepository.class);
        }
        @Bean SamlAuthenticationSuccessHandler samlAuthenticationSuccessHandler() {
            return mock(SamlAuthenticationSuccessHandler.class);
        }
    }

    @BeforeEach
    void setUp() {
        org.mockito.Mockito.reset(jwtService, userRepository, targetRepository, statusRepository);
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(TestConfig.class);
        context.refresh();
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                .build();

        Claims claims = mock(Claims.class);
        when(claims.getSubject()).thenReturn(userId.toString());
        when(jwtService.parseAndValidate("valid-token")).thenReturn(claims);
        when(jwtService.parseAndValidate("forged-token")).thenThrow(new JwtException("bad signature"));
        when(userRepository.findById(userId)).thenReturn(Optional.of(new User(
                userId, orgId, "viewer@example.com", "Viewer", null, "LOCAL", "VIEWER", "ACTIVE", Instant.now(), true, null)));
        when(targetRepository.findByIdAndOrganization(ownTarget, orgId)).thenReturn(Optional.of(new Target(
                ownTarget, orgId, "example.com", "OWN", "UNAUTHORIZED", 3600, Instant.now(), true, Instant.now(), null)));
        // Exists, but in another organization: the org-scoped lookup cannot see it.
        when(targetRepository.findByIdAndOrganization(otherOrgsTarget, otherOrgId)).thenReturn(Optional.of(new Target(
                otherOrgsTarget, otherOrgId, "example.test", "OWN", "UNAUTHORIZED", 3600, Instant.now(), true, Instant.now(), null)));
    }

    @AfterEach
    void tearDown() {
        context.close();
    }

    private static String path(UUID id) {
        return "/api/v1/targets/" + id + "/post-quantum-readiness";
    }

    @Test
    void ownTarget_200() throws Exception {
        mvc.perform(get(path(ownTarget)).header("Authorization", "Bearer valid-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalHosts").value(0))
                .andExpect(jsonPath("$.windowDays").value(14));
    }

    @Test
    void anotherOrganizationsTarget_and_unknownId_sameResponse() throws Exception {
        var foreign = mvc.perform(get(path(otherOrgsTarget)).header("Authorization", "Bearer valid-token"))
                .andExpect(status().isNotFound())
                .andReturn()
                .getResponse();
        var unknown = mvc.perform(get(path(UUID.randomUUID())).header("Authorization", "Bearer valid-token"))
                .andExpect(status().isNotFound())
                .andReturn()
                .getResponse();

        org.assertj.core.api.Assertions.assertThat(foreign.getContentAsString()).isEqualTo(unknown.getContentAsString());
        org.assertj.core.api.Assertions.assertThat(foreign.getErrorMessage()).isEqualTo(unknown.getErrorMessage());
    }

    @Test
    void unauthenticated_401_neverReachesTheController() throws Exception {
        mvc.perform(get(path(ownTarget))).andExpect(status().isUnauthorized());
        mvc.perform(get(path(ownTarget)).header("Authorization", "Bearer forged-token"))
                .andExpect(status().isUnauthorized());
        org.mockito.Mockito.verifyNoInteractions(targetRepository, statusRepository);
    }
}
