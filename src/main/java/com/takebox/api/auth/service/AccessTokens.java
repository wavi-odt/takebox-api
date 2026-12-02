package com.takebox.api.auth.service;

import com.takebox.api.config.AppProperties;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Component;

/** Emite tokens de acesso (JWT curtos). Só levam o id da conta e da sessão: nada de dados pessoais. */
@Component
public class AccessTokens {

    private final JwtEncoder encoder;
    private final AppProperties props;
    private final Clock clock;

    public AccessTokens(JwtEncoder encoder, AppProperties props, Clock clock) {
        this.encoder = encoder;
        this.props = props;
        this.clock = clock;
    }

    public record Issued(String value, String jti, Instant expiresAt) {}

    public Issued issue(String userId, String sessionId, long authTime, boolean admin) {
        Instant now = clock.instant();
        Instant exp = now.plus(props.jwt().accessTtl());
        String jti = UUID.randomUUID().toString();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(props.jwt().issuer())
                .audience(List.of(props.jwt().audience()))
                .subject(userId)
                .id(jti)
                .issuedAt(now)
                .expiresAt(exp)
                .claim("sid", sessionId)
                .claim("auth_time", authTime)
                // só indica que pode entrar em /admin; a API confirma na base de dados em cada pedido
                .claim("adm", admin)
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        String value = encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new Issued(value, jti, exp);
    }
}
