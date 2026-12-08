# Password Security Tool (Java)

Console app (JDK only, Java 17+) with:
- **Strength checker** – length, character classes, common-pattern penalty
- **Secure storage** – PBKDF2-HMAC-SHA256, 120,000 iterations, random 16-byte salt (`iterations:salt:hash`)
- **Login with lockout** – account locks after 3 failed attempts; constant-time hash comparison
- **File encryption** – AES-256-GCM, key derived from password with PBKDF2; wrong password or tampered file fails authentication

**Run**
```
javac PasswordSecurity.java
java PasswordSecurity
```
