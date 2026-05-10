package com.keycloak.practs.controller;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

import java.time.Instant;
import java.util.Map;

@RestController
public class TestController {
    private static final Logger log = LoggerFactory.getLogger(TestController.class);


    @Autowired
    private OAuth2AuthorizedClientManager authorizedClientManager;

    @Autowired
    private RestTemplate restTemplate;

    @GetMapping("/")
    public String home(Authentication authentication) {
        return "Login SUCCESS ✅ User: " + authentication.getName()
                + " Roles: " + authentication.getAuthorities();
    }

    @GetMapping("/hello")
    @PreAuthorize("hasRole('USER')")
    public String hello(OAuth2AuthenticationToken authentication) {

        OAuth2AuthorizedClient client = getFreshAuthorizedClient(authentication);

        OAuth2AccessToken accessToken = client.getAccessToken();

        log.info("Fresh access token expires at: {}", accessToken.getExpiresAt());
        log.info("Current time: {}", Instant.now());


        String tokenValue = accessToken.getTokenValue();
        log.info("Token value is: {}", tokenValue);
        log.info("Access token starts with: {}", tokenValue.substring(0, Math.min(20, tokenValue.length())));
        log.info("Access token dot count: {}", tokenValue.chars().filter(ch -> ch == '.').count());
        log.info("Access token length: {}", tokenValue.length());

        HttpHeaders headers = new HttpHeaders();
        //headers.setBearerAuth(accessToken.getTokenValue());
        headers.set(HttpHeaders.AUTHORIZATION, "Bearer " + tokenValue);

        HttpEntity<String> entity = new HttpEntity<>(headers);

        ResponseEntity<String> response = restTemplate.exchange(
                "http://localhost:8083/helloToAppB",
                HttpMethod.GET,
                entity,
                String.class
        );

        return "Response from App B: " + response.getBody();
    }

    @GetMapping("/token-status")
    public String tokenStatus(OAuth2AuthenticationToken authentication) {

        OAuth2AuthorizedClient client = getFreshAuthorizedClient(authentication);

        return """
                Access Token Expires At: %s
                Refresh Token Present: %s
                Current Time: %s
                """.formatted(
                client.getAccessToken().getExpiresAt(),
                client.getRefreshToken() != null,
                Instant.now()
        );
    }

    private OAuth2AuthorizedClient getFreshAuthorizedClient(
            OAuth2AuthenticationToken authentication) {

        OAuth2AuthorizeRequest authorizeRequest =
                OAuth2AuthorizeRequest.withClientRegistrationId(
                                authentication.getAuthorizedClientRegistrationId()
                        )
                        .principal(authentication)
                        .build();

        OAuth2AuthorizedClient client =
                authorizedClientManager.authorize(authorizeRequest);

        if (client == null) {
            throw new IllegalStateException("Unable to authorize OAuth2 client");
        }

        return client;
    }

}
