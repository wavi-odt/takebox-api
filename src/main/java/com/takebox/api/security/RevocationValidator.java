package com.takebox.api.security;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/** Recusa tokens revogados e tokens de sessões que já terminaram. */
public class RevocationValidator implements OAuth2TokenValidator<Jwt> {

    private static final OAuth2Error REVOKED = new OAuth2Error("invalid_token", "revoked", null);
    private final TokenRevocations revocations;

    public RevocationValidator(TokenRevocations revocations) {
        this.revocations = revocations;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        if (revocations.isRevoked(jwt.getId())) return OAuth2TokenValidatorResult.failure(REVOKED);
        if (!revocations.sessionAlive(jwt.getClaimAsString("sid"))) return OAuth2TokenValidatorResult.failure(REVOKED);
        return OAuth2TokenValidatorResult.success();
    }
}
