/*
 * 7. JWT Hardening
 */

package edu.nu.owaspapivulnlab.service;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {

    // Strong secret key loaded from environment variable or application.yml
    @Value("${app.jwt.secret}")
    private String secret;

    // Shorter lifetime (e.g., 15 minutes)
    @Value("${app.jwt.ttl-seconds:900}")
    private long ttlSeconds;

    // Issuer and audience claims
    @Value("${app.jwt.issuer:NU-SecureApp}")
    private String issuer;

    @Value("${app.jwt.audience:NU-Students}")
    private String audience;

    // Secure JWT generation
    public String issue(String subject, Map<String, Object> claims) {
        long now = System.currentTimeMillis();
        Key key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));

        return Jwts.builder()
                .setSubject(subject)
                .addClaims(claims)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + ttlSeconds * 1000))
                .setIssuer(issuer)
                .setAudience(audience)
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    // Strict validation (signature, expiry, issuer, audience)
    public Jws<Claims> validate(String token) throws JwtException {
        Key key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));

        return Jwts.parserBuilder()
                .requireIssuer(issuer)
                .requireAudience(audience)
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token);
    }
}
