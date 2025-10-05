//package com.example.demo.Security;
//
//
//public final class JwtConstants {
//    public static final String SECRET = "replace-with-a-very-strong-secret";
//    public static final long EXPIRATION_MS = 1000 * 60 * 60 * 8; // 8h
//    public static final String ISSUER = "auth-service";
//}

package com.example.demo.Security;
public final class JwtConstants {
    private JwtConstants() {}

    // 🔒 Replace this with a securely generated key (>=256-bit)
    public static final String SECRET = 
        "ThisIsAReallyStrongSecretKeyThatShouldBeAtLeast32BytesLong123!";

    public static final long EXPIRATION_MS = 1000 * 60 * 60 * 8; // 8 hours
    public static final String ISSUER = "auth-service";
}