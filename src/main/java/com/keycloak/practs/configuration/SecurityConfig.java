package com.keycloak.practs.configuration;

import com.keycloak.practs.service.KeycloakOidcUserService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.web.SecurityFilterChain;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

@EnableMethodSecurity
@Configuration
public class SecurityConfig {

//    @Bean
//    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
//
//        http
//                .authorizeHttpRequests(auth -> auth
//                        .anyRequest().authenticated()
//                )
//                .oauth2Login(oauth -> oauth
//                        .userInfoEndpoint(userInfo -> userInfo
//                                .oidcUserService(oidcUserService())
//                                .userAuthoritiesMapper(grantedAuthoritiesMapper())
//                        )
//                );
//
//        return http.build();
//    }
//
//    @Bean
//    public OidcUserService oidcUserService() {
//        OidcUserService service = new OidcUserService();
//
//        // Avoid /userinfo call. We use ID token claims.
//        service.setRetrieveUserInfo(userRequest -> false);
//
//        return service;
//    }
//
//    @Bean
//    public GrantedAuthoritiesMapper grantedAuthoritiesMapper() {
//        return authorities -> {
//
//            Set<GrantedAuthority> mappedAuthorities = new HashSet<>(authorities);
//
//            authorities.forEach(authority -> {
//
//                if (authority instanceof OidcUserAuthority oidcUserAuthority) {
//
//                    Map<String, Object> claims =
//                            oidcUserAuthority.getIdToken().getClaims();
//
//                    Object resourceAccessObj = claims.get("resource_access");
//
//                    // Your current token structure:
//                    // "resource_access": ["USER"]
//                    if (resourceAccessObj instanceof List<?> rolesList) {
//                        rolesList.forEach(role ->
//                                mappedAuthorities.add(
//                                        new SimpleGrantedAuthority("ROLE_" + role)
//                                )
//                        );
//                    }
//
//                    // Standard Keycloak structure, if you fix mapper later:
//                    // "resource_access": { "banking-client": { "roles": ["USER"] } }
//                    if (resourceAccessObj instanceof Map<?, ?> resourceAccessMap) {
//                        Object clientObj = resourceAccessMap.get("banking-client");
//
//                        if (clientObj instanceof Map<?, ?> clientMap) {
//                            Object rolesObj = clientMap.get("roles");
//
//                            if (rolesObj instanceof List<?> roles) {
//                                roles.forEach(role ->
//                                        mappedAuthorities.add(
//                                                new SimpleGrantedAuthority("ROLE_" + role)
//                                        )
//                                );
//                            }
//                        }
//                    }
//
//                    // Optional realm role support:
//                    Object realmAccessObj = claims.get("realm_access");
//
//                    if (realmAccessObj instanceof Map<?, ?> realmAccessMap) {
//                        Object rolesObj = realmAccessMap.get("roles");
//
//                        if (rolesObj instanceof List<?> roles) {
//                            roles.forEach(role ->
//                                    mappedAuthorities.add(
//                                            new SimpleGrantedAuthority("ROLE_" + role)
//                                    )
//                            );
//                        }
//                    }
//                }
//            });
//
//            return mappedAuthorities;
//        };
//    }
//
//    @Bean
//    public OAuth2AuthorizedClientManager authorizedClientManager(
//            ClientRegistrationRepository clientRegistrationRepository,
//            OAuth2AuthorizedClientRepository authorizedClientRepository) {
//
//        OAuth2AuthorizedClientProvider authorizedClientProvider =
//                OAuth2AuthorizedClientProviderBuilder.builder()
//                        .authorizationCode()
//                        .refreshToken() // this is the fresh-token logic
//                        .build();
//
//        DefaultOAuth2AuthorizedClientManager manager =
//                new DefaultOAuth2AuthorizedClientManager(
//                        clientRegistrationRepository,
//                        authorizedClientRepository
//                );
//
//        manager.setAuthorizedClientProvider(authorizedClientProvider);
//
//        return manager;
//    }


    private final KeycloakOidcUserService keycloakOidcUserService;

    public SecurityConfig(KeycloakOidcUserService keycloakOidcUserService) {
        this.keycloakOidcUserService = keycloakOidcUserService;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/public/**").permitAll()
                        .requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated()
                )
                .oauth2Login(oauth2 -> oauth2
                        .userInfoEndpoint(userInfo -> userInfo
                                .oidcUserService(keycloakOidcUserService)
                        )
                        .defaultSuccessUrl("/hello", true)
                )
                .logout(logout -> logout
                        .logoutSuccessUrl("/")
                );

        return http.build();
    }


}
