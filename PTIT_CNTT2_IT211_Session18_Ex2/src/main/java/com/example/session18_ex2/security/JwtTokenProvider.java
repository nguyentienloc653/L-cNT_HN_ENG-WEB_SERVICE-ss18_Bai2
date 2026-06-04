package com.example.session18_ex2.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.type.TypeReference;
import javax.crypto.SecretKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Date;

@Component
public class JwtTokenProvider {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration}")
    private long jwtExpirationInMs;

    private SecretKey getSigningKey() {
        byte[] keyBytes = this.jwtSecret.getBytes(StandardCharsets.UTF_8);
        return new SecretKeySpec(keyBytes, "HmacSHA256");
    }

    public String generateToken(Authentication authentication) {
        UserDetails userPrincipal = (UserDetails) authentication.getPrincipal();
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpirationInMs);

        try {
            ObjectMapper mapper = new ObjectMapper();
            java.util.Map<String, Object> header = new java.util.HashMap<>();
            header.put("alg", "HS256");
            header.put("typ", "JWT");

            java.util.Map<String, Object> payload = new java.util.HashMap<>();
            payload.put("sub", userPrincipal.getUsername());
            payload.put("iat", now.getTime() / 1000L);
            payload.put("exp", expiryDate.getTime() / 1000L);

            String headerJson = mapper.writeValueAsString(header);
            String payloadJson = mapper.writeValueAsString(payload);

            String headerEnc = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));
            String payloadEnc = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));

            String headerPayload = headerEnc + "." + payloadEnc;

            Mac hmac = Mac.getInstance("HmacSHA256");
            SecretKeySpec keySpec = new SecretKeySpec(jwtSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            hmac.init(keySpec);
            byte[] sig = hmac.doFinal(headerPayload.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            String signature = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sig);

            return headerPayload + "." + signature;
        } catch (Exception ex) {
            throw new RuntimeException("Failed to generate JWT", ex);
        }
    }

    public String getEmailFromJWT(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) return null;
            byte[] payload = java.util.Base64.getUrlDecoder().decode(parts[1]);
            ObjectMapper mapper = new ObjectMapper();
            java.util.Map<String, Object> map = mapper.readValue(payload, new TypeReference<java.util.Map<String, Object>>(){});
            Object sub = map.get("sub");
            return sub != null ? sub.toString() : null;
        } catch (Exception ex) {
            return null;
        }
    }

    private boolean verifySignature(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) return false;
            String headerPayload = parts[0] + "." + parts[1];
            byte[] secretBytes = jwtSecret.getBytes(StandardCharsets.UTF_8);
            Mac hmac = Mac.getInstance("HmacSHA256");
            SecretKeySpec keySpec = new SecretKeySpec(secretBytes, "HmacSHA256");
            hmac.init(keySpec);
            byte[] sig = hmac.doFinal(headerPayload.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            String computed = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
            return computed.equals(parts[2]);
        } catch (Exception e) {
            return false;
        }
    }

    public boolean validateToken(String authToken) {
        try {
            if (!verifySignature(authToken)) return false;
            String[] parts = authToken.split("\\.");
            byte[] payload = java.util.Base64.getUrlDecoder().decode(parts[1]);
            ObjectMapper mapper = new ObjectMapper();
            java.util.Map<String, Object> map = mapper.readValue(payload, new TypeReference<java.util.Map<String, Object>>(){});
            Object expObj = map.get("exp");
            if (expObj == null) return true; // no exp claim -> consider valid
            long exp;
            if (expObj instanceof Number) {
                exp = ((Number) expObj).longValue();
            } else {
                exp = Long.parseLong(expObj.toString());
            }
            // exp is numeric date (seconds since epoch) per JWT spec
            long expMillis = (exp < 1_000_000_000_000L) ? exp * 1000L : exp; // if seconds, convert to ms
            return System.currentTimeMillis() < expMillis;
        } catch (Exception ex) {
            return false;
        }
    }
}