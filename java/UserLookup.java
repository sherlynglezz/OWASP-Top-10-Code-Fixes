import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

// Sample 5. Use a connection with only the permissions needed for this lookup.
public final class UserLookup {
    private static final String LOOKUP = "SELECT id, username FROM users WHERE username = ?";

    private UserLookup() {}

    public record UserSummary(long id, String username) {}

    public static Optional<UserSummary> findByUsername(Connection connection, String username)
            throws SQLException {
        if (username == null || !username.matches("[A-Za-z0-9_]{1,32}")) {
            return Optional.empty();
        }
        try (PreparedStatement statement = connection.prepareStatement(LOOKUP)) {
            statement.setString(1, username);
            try (ResultSet rows = statement.executeQuery()) {
                if (!rows.next()) return Optional.empty();
                return Optional.of(new UserSummary(rows.getLong("id"), rows.getString("username")));
            }
        }
    }
}
