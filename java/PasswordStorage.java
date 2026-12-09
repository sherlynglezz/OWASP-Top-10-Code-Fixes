import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

// Sample 3. Random salt and a slow password-specific key derivation function.
public final class PasswordStorage {
    private static final int ITERATIONS = 600_000;
    private static final int SALT_BYTES = 16;
    private static final int DIGEST_BYTES = 32;
    private static final String PREFIX = "pbkdf2-sha256$" + ITERATIONS + "$";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private PasswordStorage() {}

    public static String hashPassword(char[] password) throws GeneralSecurityException {
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        return PREFIX + HEX.formatHex(salt) + "$" + HEX.formatHex(derive(password, salt));
    }

    static boolean verifyPassword(char[] password, String stored)
            throws GeneralSecurityException {
        if (stored == null || !stored.startsWith(PREFIX)) return false;
        String[] parts = stored.substring(PREFIX.length()).split("\\$", -1);
        if (parts.length != 2 || parts[0].length() != SALT_BYTES * 2
                || parts[1].length() != DIGEST_BYTES * 2) return false;

        byte[] salt;
        byte[] expected;
        try {
            salt = HEX.parseHex(parts[0]);
            expected = HEX.parseHex(parts[1]);
        } catch (IllegalArgumentException error) {
            return false;
        }
        byte[] actual = derive(password, salt);
        try {
            return MessageDigest.isEqual(expected, actual);
        } finally {
            Arrays.fill(actual, (byte) 0);
        }
    }

    private static byte[] derive(char[] password, byte[] salt)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, DIGEST_BYTES * Byte.SIZE);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }
}
