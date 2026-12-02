package com.takebox.api.config;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.takebox.api.security.RevocationValidator;
import com.takebox.api.security.TokenRevocations;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

/** Assinatura e verificação dos tokens de acesso (HS256 com um segredo de pelo menos 256 bits). */
@Configuration
public class JwtConfig {

    @Bean
    SecretKey jwtKey(AppProperties props) {
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(props.jwt().secret().trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("takebox.jwt.secret (JWT_SECRET) tem de estar em base64");
        }
        if (raw.length < 32) throw new IllegalStateException("takebox.jwt.secret (JWT_SECRET) tem de ter pelo menos 32 bytes");
        return new SecretKeySpec(raw, "HmacSHA256");
    }

    @Bean
    JwtEncoder jwtEncoder(SecretKey jwtKey) {
        return new NimbusJwtEncoder(new ImmutableSecret<>(jwtKey));
    }

    @Bean
    JwtDecoder jwtDecoder(SecretKey jwtKey, AppProperties props, TokenRevocations revocations) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(jwtKey).macAlgorithm(MacAlgorithm.HS256).build();
        String audience = props.jwt().audience();
        OAuth2TokenValidator<Jwt> audienceValidator = jwt -> jwt.getAudience() != null && jwt.getAudience().contains(audience)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "audience", null));
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(List.<OAuth2TokenValidator<Jwt>>of(
                // sem folga: o token de acesso é curto e o refresh resolve
                new JwtTimestampValidator(Duration.ZERO),
                new JwtIssuerValidator(props.jwt().issuer()),
                audienceValidator,
                new RevocationValidator(revocations))));
        return decoder;
    }
}
