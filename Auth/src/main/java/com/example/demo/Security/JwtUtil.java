package com.example.demo.Security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.*;

/**
 * JWT utility for generating and validating tokens.
 */
@Component
public class JwtUtil {

    // better: load from application.properties in the future
    private static final Key key = Keys.hmacShaKeyFor(JwtConstants.SECRET.getBytes());

    public static final long EXPIRATION_MS = JwtConstants.EXPIRATION_MS;

    /**
     * Generate JWT token for a user with roles
     */
    public String generateToken(String username, List<String> roles) {
        long now = System.currentTimeMillis();

        return Jwts.builder()
                .setSubject(username)
                .claim("roles", roles)
                .setIssuer(JwtConstants.ISSUER)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + JwtConstants.EXPIRATION_MS))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    /**
     * Validate and parse JWT token
     */
    public Claims validate(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }
}