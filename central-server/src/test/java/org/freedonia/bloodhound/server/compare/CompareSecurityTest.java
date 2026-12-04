package org.freedonia.bloodhound.server.compare;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.Filter;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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
import org.freedonia.bloodhound.server.portfolio.Portfolio;
import org.freedonia.bloodhound.server.portfolio.PortfolioRepository;
import org.freedonia.bloodhound.server.portfolio.PortfolioService;
import org.freedonia.bloodhound.server.postquantum.PostQuantumStatusRepository;
import org.freedonia.bloodhound.server.scim.ScimTokenRateLimiter;
import org.freedonia.bloodhound.server.scim.ScimTokenRepository;
import org.freedonia.bloodhound.server.scoring.ScoreSnapshotRepository;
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
 * The Compare endpoint's portfolio post-quantum figure behind the real {@link SecurityConfig}
 * filter chain, in the style of PostQuantumReadinessSecurityTest: a request without valid
 * credentials never reaches the controller, another organization's portfolio gets exactly the
 * response an unknown id gets and never reaches the post-quantum query, and the query is scoped
 * to the caller's organization from the token, never from the request.
 */
class CompareSecurityTest {

    private static final JwtService jwtService = mock(JwtService.class);
    private static final UserRepository userRepository = mock(UserRepository.class);
    private static final TargetRepository targetRepository = mock(TargetRepository.class);
    private static final ScoreSnapshotRepository scoreSnapshotRepository = mock(ScoreSnapshotRepository.class);
    private static final PortfolioRepository portfolioRepository = mock(PortfolioRepository.class);
    private static final PortfolioService portfolioService = mock(PortfolioService.class);
    private static final PostQuantumStatusRepository statusRepository = mock(PostQuantumStatusRepository.class);

    private final UUID orgId = UUID.randomUUID();
    private final UUID otherOrgId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final UUID ownPortfolio = UUID.randomUUID();
    private final UUID otherOrgsPortfolio = UUID.randomUUID();

    private AnnotationConfigWebApplicationContext context;
    private MockMvc mvc;

    @Configuration
    @EnableWebMvc
    @EnableWebSecurity
    @Import({SecurityConfig.class, CompareController.class})
    static class TestConfig {
        @Bean JwtService jwtService() { return jwtService; }
        @Bean UserRepository userRepository() { return userRepository; }
        @Bean TargetRepository targetRepository() { return targetRepository; }
        @Bean ScoreSnapshotRepository scoreSnapshotRepository() { return scoreSnapshotRepository; }
        @Bean PortfolioRepository portfolioRepository() { return portfolioRepository; }
        @Bean PortfolioService portfolioService() { return portfolioService; }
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
        org.mockito.Mockito.reset(
                jwtService, userRepository, targetRepository, scoreSnapshotRepository, portfolioRepository,
                portfolioService, statusRepository);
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
        when(portfolioRepository.findByIdAndOrganization(ownPortfolio, orgId))
                .thenReturn(Optional.of(new Portfolio(ownPortfolio, orgId, "Example group", Instant.now())));
        // Exists, but in another organization: the org-scoped lookup cannot see it.
        when(portfolioRepository.findByIdAndOrganization(otherOrgsPortfolio, otherOrgId))
                .thenReturn(Optional.of(new Portfolio(otherOrgsPortfolio, otherOrgId, "Other group", Instant.now())));
        when(portfolioService.computeBlendedHistory(any(), any(), any())).thenReturn(List.of());
    }

    @AfterEach
    void tearDown() {
        context.close();
    }

    @Test
    void ownPortfolio_200_pooledFigure_queryScopedToTheCallersOrganization() throws Exception {
        when(statusRepository.countByStatusForPortfolios(eq(orgId), eq(List.of(ownPortfolio)), any()))
                .thenReturn(Map.of(ownPortfolio, Map.of("SUPPORTED", 10, "NOT_SUPPORTED", 3)));

        mvc.perform(get("/api/v1/compare")
                        .param("portfolioIds", ownPortfolio.toString())
                        .header("Authorization", "Bearer valid-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].targetType").value("PORTFOLIO"))
                .andExpect(jsonPath("$[0].postQuantumReadinessPercent").value(77))
                .andExpect(jsonPath("$[0].postQuantumCheckedHosts").value(13));

        verify(statusRepository).countByStatusForPortfolios(eq(orgId), eq(List.of(ownPortfolio)), any());
        verify(statusRepository, never()).countByStatusForPortfolios(eq(otherOrgId), any(), any());
    }

    @Test
    void anotherOrganizationsPortfolio_and_unknownId_sameResponse_neverQueriesPostQuantumStatus() throws Exception {
        var foreign = mvc.perform(get("/api/v1/compare")
                        .param("portfolioIds", otherOrgsPortfolio.toString())
                        .header("Authorization", "Bearer valid-token"))
                .andExpect(status().isNotFound())
                .andReturn()
                .getResponse();
        var unknown = mvc.perform(get("/api/v1/compare")
                        .param("portfolioIds", UUID.randomUUID().toString())
                        .header("Authorization", "Bearer valid-token"))
                .andExpect(status().isNotFound())
                .andReturn()
                .getResponse();
        // Mixed with the caller's own portfolio, still refused as a whole.
        mvc.perform(get("/api/v1/compare")
                        .param("portfolioIds", ownPortfolio.toString(), otherOrgsPortfolio.toString())
                        .header("Authorization", "Bearer valid-token"))
                .andExpect(status().isNotFound());

        assertThat(foreign.getContentAsString()).isEqualTo(unknown.getContentAsString());
        assertThat(foreign.getErrorMessage()).isEqualTo(unknown.getErrorMessage());
        verify(statusRepository, never()).countByStatusForPortfolios(any(), any(), any());
    }

    @Test
    void unauthenticated_401_neverReachesTheController() throws Exception {
        mvc.perform(get("/api/v1/compare").param("portfolioIds", ownPortfolio.toString()))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/compare")
                        .param("portfolioIds", ownPortfolio.toString())
                        .header("Authorization", "Bearer forged-token"))
                .andExpect(status().isUnauthorized());
        org.mockito.Mockito.verifyNoInteractions(portfolioRepository, statusRepository);
    }
}
