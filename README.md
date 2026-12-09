# OWASP Top 10 Code Fixes

This project explains and corrects the ten numbered samples in the assignment. The sample headings follow [OWASP Top 10:2021](https://top10.owasp.org/2021/). The ten samples cover seven OWASP categories. The Flask and SQLite demo shows how authentication identifies the signed-in user and how authorization enforces the user and admin roles.

## Run the demo on Windows

Install Python 3.10 or later with SQLite 3.35 or later. Open PowerShell or a VS Code PowerShell terminal in the extracted project folder. Run the commands below. When prompted, choose a different password of 15–128 characters for each test user.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:OWASP_DEMO_SECRET = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))")
.\.venv\Scripts\python.exe -m flask --app app add-user reader user
.\.venv\Scripts\python.exe -m flask --app app add-user reviewer admin
.\.venv\Scripts\python.exe -m flask --app app run
```

Open [the local app](http://127.0.0.1:5000/). In a fresh database, those commands create account IDs 1 and 2. Use the displayed account link or the admin dashboard to confirm the IDs if you already created accounts.

| Try this | Expected result |
| --- | --- |
| Open `/account/1` while signed out | The server returns HTTP 401. |
| Sign in as `reader` and use **View my account** | You see the account ID, username, and role. |
| While signed in as `reader`, open `/account/2` and `/admin` | Both return HTTP 403. |
| Sign out and sign in as `reviewer` | The admin dashboard opens and `/account/1` is accessible. |
| Submit a wrong password | The sign-in page displays a generic error. |

To try recovery, stop the local server with Ctrl+C, issue the recovery token in the same terminal, and restart the server. Use **Use a recovery token** on the sign-in page. Enter the token and a new test password. The token works once, expires after 15 minutes, and resets only the account selected by the trusted operator.

```powershell
.\.venv\Scripts\python.exe -m flask --app app issue-reset reader
.\.venv\Scripts\python.exe -m flask --app app run
```

The terminal models a trusted operator who has already verified the account owner and delivers the token privately. There is no public token issuance route or email setup. The server listens on loopback for class demonstrations. The demo uses per-IP rate limits. A deployed app should add account-aware throttling, configure trusted proxies and HTTPS, set `OWASP_DEMO_HTTPS=1` for Secure cookies, and keep secrets and the SQLite database out of Git.

## 1. Express profile route — Broken Access Control

**Risk.** The route trusts a user ID in the URL and returns the whole document. Without a server-side ownership check, a person could see another user's private profile. Returning the whole record may also expose fields intended for internal use. Sending raw errors could disclose implementation details.

**Secure fix.** [javascript/access-control.js](javascript/access-control.js) uses trusted authentication middleware, validates the object ID, and checks that the requester owns the profile or has the admin role. The check runs before the database lookup. A projection and explicit response fields restrict the data returned. Use the app's error handler to log server errors privately and return generic production responses.

**OWASP reference.** [A01:2021 Broken Access Control](https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/)

## 2. Flask account route — Broken Access Control

**Risk.** The route uses the requested account ID without checking the caller's identity or permissions. This is an insecure direct object reference. If the account serializer includes sensitive fields, those fields could also be disclosed. Calling the serializer on a missing account can fail.

**Secure fix.** [app.py](app.py) requires a valid session and verifies account ownership or the admin role before looking up the requested account. SQLite binds the ID as a parameter. The route returns only the account ID, username, and role, and returns 404 for a missing record when the requester is authorized to look it up.

**OWASP reference.** [A01:2021 Broken Access Control](https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/)

## 3. Java MD5 password hashing — Cryptographic Failures

**Risk.** MD5 is a fast, general-purpose hash and the sample uses no salt. If a password database is stolen, identical passwords produce identical digests and attackers can check guesses cheaply. Recovered passwords could also put accounts at other services at risk if users reused them.

**Secure fix.** [java/PasswordStorage.java](java/PasswordStorage.java) uses PBKDF2-HMAC-SHA256 with 600,000 iterations and a new 16-byte salt for every password. The salt prevents identical passwords from producing identical stored values, and the work factor makes each password guess more expensive. The stored value contains the algorithm, work factor, salt, and derived digest so verification can reproduce the calculation.

**OWASP references.** [A02:2021 Cryptographic Failures](https://top10.owasp.org/2021/A02_2021-Cryptographic_Failures/) · [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

## 4. Python SHA-1 password hashing — Cryptographic Failures

**Risk.** A single unsalted SHA-1 digest is fast to calculate. Someone with a copy of the database can check candidate passwords offline and recognize accounts that share a password.

**Secure fix.** [passwords.py](passwords.py) uses Python's PBKDF2-HMAC-SHA256 at 600,000 iterations with a cryptographically random 16-byte salt. Verification recalculates the digest with the stored salt and compares the results with `hmac.compare_digest`. The Flask app uses this storage format for new and reset passwords. For exercises starting with legacy MD5 or SHA-1 records, reset those accounts to create new hashes from the new passwords.

**OWASP references.** [A02:2021 Cryptographic Failures](https://top10.owasp.org/2021/A02_2021-Cryptographic_Failures/) · [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

## 5. Java SQL query — Injection

**Risk.** Concatenating the request's username into a SQL statement lets input change how the database interprets the query. Depending on the database permissions, a vulnerable lookup could expose private records or allow changes beyond the app's intent. Selecting every column also expands the sensitive data available to the calling code.

**Secure fix.** [java/UserLookup.java](java/UserLookup.java) creates a JDBC `PreparedStatement` and binds the username as a string with `setString`. The SQL query structure stays fixed. The method selects only the required fields and closes the statement and results. The caller owns the database connection and should supply a read-only account when practical.

**OWASP references.** [A03:2021 Injection](https://top10.owasp.org/2021/A03_2021-Injection/) · [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## 6. MongoDB username lookup — Injection

**Risk.** Depending on the query parser, a query parameter can arrive as a structured object or array. Inserting it into a MongoDB filter can change its meaning from a username lookup to a broader condition. That can expose an account outside the intended lookup. Throwing database errors from a callback can also disrupt the app.

**Secure fix.** [javascript/nosql-injection.js](javascript/nosql-injection.js) requires an authenticated admin and accepts only a single string that follows the username format. The server builds the equality filter itself and requests only the visible fields. Unexpected driver errors go through Express error middleware.

**OWASP references.** [A03:2021 Injection](https://top10.owasp.org/2021/A03_2021-Injection/) · [NoSQL Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html)

## 7. Password reset workflow — Insecure Design

**Risk.** The original workflow treats knowledge of an email address as permission to reset its password. Anyone who knows the address could take over the account. The sample also saves the new password directly, which exposes it if the database is compromised.

**Secure fix.** [app.py](app.py) uses a 256-bit random, account-bound recovery token from a trusted operator. Only a digest of the token is stored. Issuing a new token replaces the existing one, and redemption deletes a valid token and updates the salted password hash within one transaction. The transaction also revokes existing sessions. The form uses CSRF protection and rate limiting. In an email-based implementation, send the token only to an independently verified account address and use the same reset request response for existing and unknown accounts.

**OWASP references.** [A04:2021 Insecure Design](https://top10.owasp.org/2021/A04_2021-Insecure_Design/) · [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)

## 8. External script tag — Software and Data Integrity Failures

**Risk.** The browser runs whatever JavaScript the CDN supplies at the script URL. If someone alters the CDN file or the publisher's distribution process, the modified script can run with the page's privileges and read content or interact with the application as the user.

**Secure fix.** [integrity-demo.html](integrity-demo.html) shows the replacement using a reviewed [local script copy](static/status-library.js) and a real SHA-384 Subresource Integrity value. The browser checks the fetched script against that value before execution. The review step establishes what bytes the project trusts. For an approved cross-origin CDN asset, pin a version and digest, add `crossorigin="anonymous"`, and use a CDN that permits the CORS request.

To check it in a browser, copy the HTML file and the `static` folder into a temporary folder. Run `py -m http.server 8000 --bind 127.0.0.1` there and open [the integrity demo](http://127.0.0.1:8000/integrity-demo.html). It displays “Reviewed script loaded.”

**OWASP references.** [A08:2021 Software and Data Integrity Failures](https://top10.owasp.org/2021/A08_2021-Software_and_Data_Integrity_Failures/) · [Third Party JavaScript Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html)

## 9. Server-side URL fetch — Server-Side Request Forgery

**Risk.** The caller supplies a full URL that the server opens with its own network access. This can expose services that are reachable from the server but hidden from the public internet. Following redirects can also change where an apparently approved request ends up.

**Secure fix.** [safe_fetch.py](safe_fetch.py) accepts a document ID and maps it to a URL defined in code. The caller cannot choose the scheme, host, port, or path. The client uses normal HTTPS certificate validation, rejects redirects, ignores environment proxies, and checks the response size with a read limit. A deployment should also configure network egress controls to restrict reachability to approved services.

**OWASP references.** [A10:2021 Server-Side Request Forgery](https://top10.owasp.org/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/) · [SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

## 10. Java password comparison — Identification and Authentication Failures

**Risk.** Comparing the input directly with a stored password suggests that the application can retrieve the original password. A data breach would reveal usable credentials immediately. The sample also leaves out protections against repeated login attempts and session reuse.

**Secure fix.** [java/LoginVerifier.java](java/LoginVerifier.java) verifies a candidate password against the salted PBKDF2 record from sample 3. The digest comparison uses `MessageDigest.isEqual` and a missing account goes through a dummy password hash check before the method returns failure. The calling application should throttle attempts, use one generic error for invalid credentials, and create a fresh session on success. The Flask login demo shows these controls at the route level.

**OWASP references.** [A07:2021 Identification and Authentication Failures](https://top10.owasp.org/2021/A07_2021-Identification_and_Authentication_Failures/) · [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Java and JavaScript examples

The Java examples compile with JDK 17 or later using `javac java/PasswordStorage.java java/LoginVerifier.java java/UserLookup.java`. The SQL example plugs into an existing JDBC connection. The JavaScript examples are Express route modules that plug into an authenticated application with Mongoose or a MongoDB driver. They take authentication middleware, which must supply an identity and role read from a trusted session and account store.

## GitHub submission

Extract the ZIP. In GitHub Desktop, create a repository named `OWASP-Top-10-Code-Fixes`, then copy the **contents** of the extracted project folder into the repository folder. Commit the changes, publish the repository with the visibility your course requires, and submit the URL of the repository itself in IvyLearn. The README and code should appear on the repository's main page when opened. [GitHub file upload documentation](https://docs.github.com/en/repositories/working-with-files/managing-files/adding-a-file-to-a-repository)
