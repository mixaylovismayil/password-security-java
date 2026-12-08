import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;

/**
 * Password security tool:
 *  1) password strength check
 *  2) secure password storage: PBKDF2-HMAC-SHA256 + random salt
 *  3) login with attempt limit (lockout)
 *  4) file encryption/decryption: AES-256-GCM, key derived from password
 * Uses only the standard JDK.
 */
public class PasswordSecurity {
    private static final int ITERATIONS = 120_000;
    private static final int SALT_LEN = 16, IV_LEN = 12, KEY_BITS = 256;
    private static final int MAX_ATTEMPTS = 3;
    private static final SecureRandom RNG = new SecureRandom();

    // ---------- 1. strength ----------
    static String strength(String pw) {
        int score = 0;
        if (pw.length() >= 8) score++;
        if (pw.length() >= 12) score++;
        if (pw.chars().anyMatch(Character::isLowerCase)) score++;
        if (pw.chars().anyMatch(Character::isUpperCase)) score++;
        if (pw.chars().anyMatch(Character::isDigit)) score++;
        if (pw.chars().anyMatch(c -> !Character.isLetterOrDigit(c))) score++;
        if (pw.toLowerCase().matches(".*(password|qwerty|123456|admin).*")) score = Math.min(score, 2);
        return score <= 2 ? "WEAK" : score <= 4 ? "MEDIUM" : "STRONG";
    }

    // ---------- 2. hashing ----------
    static byte[] pbkdf2(char[] pw, byte[] salt, int bits) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return f.generateSecret(new PBEKeySpec(pw, salt, ITERATIONS, bits)).getEncoded();
    }

    /** Stored format: iterations:saltBase64:hashBase64 */
    static String hashPassword(String pw) throws Exception {
        byte[] salt = new byte[SALT_LEN];
        RNG.nextBytes(salt);
        byte[] hash = pbkdf2(pw.toCharArray(), salt, KEY_BITS);
        return ITERATIONS + ":" + Base64.getEncoder().encodeToString(salt)
                + ":" + Base64.getEncoder().encodeToString(hash);
    }

    static boolean verify(String pw, String stored) throws Exception {
        String[] p = stored.split(":");
        byte[] salt = Base64.getDecoder().decode(p[1]);
        byte[] expected = Base64.getDecoder().decode(p[2]);
        byte[] actual = pbkdf2(pw.toCharArray(), salt, expected.length * 8);
        return MessageDigest.isEqual(expected, actual); // constant-time compare
    }

    // ---------- 3. users + lockout ----------
    static final Map<String, String> users = new HashMap<>();
    static final Map<String, Integer> failed = new HashMap<>();

    static void register(String user, String pw) throws Exception {
        if (strength(pw).equals("WEAK")) throw new IllegalArgumentException("Password too weak");
        users.put(user, hashPassword(pw));
    }

    static String login(String user, String pw) throws Exception {
        if (failed.getOrDefault(user, 0) >= MAX_ATTEMPTS) return "LOCKED";
        String stored = users.get(user);
        if (stored != null && verify(pw, stored)) {
            failed.put(user, 0);
            return "OK";
        }
        failed.merge(user, 1, Integer::sum);
        return "FAIL";
    }

    // ---------- 4. file encryption (AES-GCM) ----------
    /** Output file: salt | iv | ciphertext+tag */
    static void encryptFile(Path in, Path out, String pw) throws Exception {
        byte[] salt = new byte[SALT_LEN], iv = new byte[IV_LEN];
        RNG.nextBytes(salt);
        RNG.nextBytes(iv);
        SecretKey key = new SecretKeySpec(pbkdf2(pw.toCharArray(), salt, KEY_BITS), "AES");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(Files.readAllBytes(in));
        Files.write(out, ByteBuffer.allocate(SALT_LEN + IV_LEN + ct.length)
                .put(salt).put(iv).put(ct).array());
    }

    static void decryptFile(Path in, Path out, String pw) throws Exception {
        ByteBuffer buf = ByteBuffer.wrap(Files.readAllBytes(in));
        byte[] salt = new byte[SALT_LEN], iv = new byte[IV_LEN];
        buf.get(salt);
        buf.get(iv);
        byte[] ct = new byte[buf.remaining()];
        buf.get(ct);
        SecretKey key = new SecretKeySpec(pbkdf2(pw.toCharArray(), salt, KEY_BITS), "AES");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        Files.write(out, c.doFinal(ct)); // throws if wrong password or file tampered
    }

    // ---------- menu ----------
    public static void main(String[] args) throws Exception {
        Scanner sc = new Scanner(System.in);
        while (true) {
            System.out.println("\n1) Check strength  2) Register  3) Login  4) Encrypt file  5) Decrypt file  0) Exit");
            System.out.print("> ");
            String choice = sc.nextLine().trim();
            try {
                switch (choice) {
                    case "1" -> { System.out.print("Password: "); System.out.println(strength(sc.nextLine())); }
                    case "2" -> {
                        System.out.print("Username: "); String u = sc.nextLine();
                        System.out.print("Password: "); register(u, sc.nextLine());
                        System.out.println("Registered. Stored: " + users.get(u));
                    }
                    case "3" -> {
                        System.out.print("Username: "); String u = sc.nextLine();
                        System.out.print("Password: "); System.out.println(login(u, sc.nextLine()));
                    }
                    case "4", "5" -> {
                        System.out.print("Input file: "); Path in = Path.of(sc.nextLine());
                        System.out.print("Output file: "); Path out = Path.of(sc.nextLine());
                        System.out.print("Password: "); String pw = sc.nextLine();
                        if (choice.equals("4")) encryptFile(in, out, pw); else decryptFile(in, out, pw);
                        System.out.println("Done.");
                    }
                    case "0" -> { return; }
                    default -> System.out.println("Invalid choice");
                }
            } catch (Exception e) {
                System.out.println("Error: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
            }
        }
    }
}
