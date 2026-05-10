package com.keycloak.practs.service;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

@Service
public class KeycloakOidcUserService extends OidcUserService {
    @Override
    public OidcUser loadUser(OidcUserRequest userRequest) {

        OidcIdToken idToken = userRequest.getIdToken();

        Collection<GrantedAuthority> authorities = new ArrayList<>();

        authorities.add(new SimpleGrantedAuthority("OIDC_USER"));

        Map<String, Object> claims = idToken.getClaims();

        List<String> roles = extractRoles(claims);

        for (String role : roles) {
            authorities.add(new SimpleGrantedAuthority("ROLE_" + role));
        }

        return new DefaultOidcUser(
                authorities,
                idToken,
                "preferred_username"
        );
    }

    private List<String> extractRoles(Map<String, Object> claims) {

        Object rolesObject = claims.get("roles");

        if (rolesObject instanceof List<?> rolesList) {
            List<String> roles = new ArrayList<>();

            for (Object role : rolesList) {
                if (role instanceof String) {
                    roles.add((String) role);
                }
            }

            return roles;
        }

        Object resourceAccessObject = claims.get("resource_access");

        if (resourceAccessObject instanceof List<?> resourceRolesList) {
            List<String> roles = new ArrayList<>();

            for (Object role : resourceRolesList) {
                if (role instanceof String) {
                    roles.add((String) role);
                }
            }

            return roles;
        }

        return List.of();
    }
}
