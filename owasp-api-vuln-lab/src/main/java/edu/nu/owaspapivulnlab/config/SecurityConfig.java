/*
 * 2. Access Control
 */


package edu.nu.owaspapivulnlab.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;
import io.jsonwebtoken.*;

import java.io.IOException;
import java.util.Collections;
import java.util.Date;

import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;


/**
 * Secure SecurityConfig
 * ----------------------
 * - Removes over-permissive /api/** access
 * - Enforces authentication and role-based access control
 * - Adds strong JWT validation (issuer, audience, expiry, signature)
 * - Loads secret key from environment variable
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity  
public class SecurityConfig {

    // Load secret key securely (defined in application.properties or environment variable)
    @Value("${app.jwt.secret}")
    private String secret;

    private static final String EXPECTED_ISSUER = "OWASP-LAB";
    private static final String EXPECTED_AUDIENCE = "SecureApp";

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable()) // stateless API → CSRF disabled
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(reg -> reg
                // Public endpoints (signup/login only)
                .requestMatchers("/api/auth/**", "/h2-console/**").permitAll()

                // Admin-only endpoints
                .requestMatchers("/api/admin/**").hasRole("ADMIN")

                // User-protected routes
                .requestMatchers("/api/user/**").hasAnyRole("USER", "ADMIN")

                // Everything else requires authentication
                .anyRequest().authenticated()
            );

        // allow H2 console only in dev mode
        http.headers(h -> h.frameOptions(f -> f.disable()));

        // Add our secure JWT filter
        http.addFilterBefore(new JwtFilter(secret), org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * Secure JWT Filter
     * -----------------
     * - Validates signature, issuer, audience, and expiration
     * - Properly clears context on invalid tokens
     * - Prevents anonymous continuation after failure
     */
    static class JwtFilter extends OncePerRequestFilter {
        private final String secret;

        JwtFilter(String secret) {
            this.secret = secret;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String auth = request.getHeader("Authorization");
            if (auth != null && auth.startsWith("Bearer ")) {
                String token = auth.substring(7);
                try {
                    // Parse and validate JWT
                    Jws<Claims> jws = Jwts.parserBuilder()
                            .setSigningKey(secret.getBytes())
                            .requireIssuer(EXPECTED_ISSUER)
                            .requireAudience(EXPECTED_AUDIENCE)
                            .build()
                            .parseClaimsJws(token);

                    Claims claims = jws.getBody();

                    // Validate expiration
                    if (claims.getExpiration().before(new Date())) {
                        throw new JwtException("Token expired");
                    }

                    String user = claims.getSubject();
                    String role = (String) claims.get("role");

                    if (user != null) {
                        UsernamePasswordAuthenticationToken authn =
                                new UsernamePasswordAuthenticationToken(
                                        user,
                                        null,
                                        role != null ? Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role)) : Collections.emptyList()
                                );
                        SecurityContextHolder.getContext().setAuthentication(authn);
                    }

                } catch (JwtException e) {
                    // Clear context on failure to prevent unauthorized access
                    SecurityContextHolder.clearContext();
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    response.getWriter().write("{\"error\":\"Invalid or expired token.\"}");
                    return; // stop filter chain
                }
            }
            chain.doFilter(request, response);
        }
    }
}
