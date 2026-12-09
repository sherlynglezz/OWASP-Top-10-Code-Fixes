import java.security.GeneralSecurityException;
import java.util.Arrays;

// Sample 10. Call after throttling the request and retrieving the stored hash.
// The caller should use a generic failure and rotate the session on success.
public final class LoginVerifier {
    private final String dummyHash;

    public LoginVerifier() throws GeneralSecurityException {
        // The dummy value keeps the missing-account path computationally comparable.
        char[] dummy = "Dummy credential for a missing account".toCharArray();
        try {
            dummyHash = PasswordStorage.hashPassword(dummy);
        } finally {
            Arrays.fill(dummy, '\0');
        }
    }

    public boolean verifyLogin(char[] submittedPassword, String storedPasswordHash)
            throws GeneralSecurityException {
        if (submittedPassword == null) return false;
        try {
            if (submittedPassword.length < 1 || submittedPassword.length > 256) return false;
            String candidateHash = storedPasswordHash == null ? dummyHash : storedPasswordHash;
            boolean matches = PasswordStorage.verifyPassword(submittedPassword, candidateHash);
            return matches && storedPasswordHash != null;
        } finally {
            Arrays.fill(submittedPassword, '\0');
        }
    }
}
