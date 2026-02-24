<?php
// ============================================================
// config.php — Central configuration & PDO connection
// SECURITY: This file should be placed ABOVE the web root,
// or protected via .htaccess (Deny from all).
// ============================================================

// Enable error reporting for debugging (disable in production)
error_reporting(E_ALL);
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');

// ---------- Database credentials (use .env in production) ----------
define('DB_HOST', '127.0.0.1');
define('DB_PORT', '3306');
define('DB_NAME', 'secure_auth');
define('DB_USER', 'root');       // Change in production
define('DB_PASS', '');           // Change in production
define('DB_CHARSET', 'utf8mb4');

// ---------- Security settings ----------
define('MAX_LOGIN_ATTEMPTS',  5);       // Lock after N failures
define('LOCKOUT_WINDOW_SECS', 60);      // 1-minute window
define('LOCKOUT_DELAY_SECS',  2);       // Sleep on each failed attempt
define('MAX_REGISTRATION_PER_IP', 5);   // Max registrations per IP per hour
define('REGISTRATION_WINDOW_SECS', 3600); // 1 hour window
define('REMEMBER_ME_DAYS', 30);          // Remember me token validity

// ---------- Session settings (applied before session_start) ----------
define('SESSION_LIFETIME', 1800);       // 30 minutes idle timeout
define('SESSION_NAME', '__Secure_sess'); // Prefix signals Secure cookie

// ---------- Application base URL (no trailing slash) ----------
define('BASE_URL', 'http://localhost/project');

// ============================================================
// Secure session configuration
// Must be called before ANY session_start() elsewhere.
// ============================================================
function configure_session(): void {
    ini_set('session.use_strict_mode',   '1'); // Reject uninitialized IDs
    ini_set('session.use_only_cookies',  '1'); // No URL-based session IDs
    ini_set('session.use_trans_sid',     '0'); // Same as above, belt+suspenders
    ini_set('session.cookie_httponly',   '1'); // JS cannot read the cookie
    ini_set('session.cookie_samesite',   'Strict');
    ini_set('session.gc_maxlifetime',    (string) SESSION_LIFETIME);

    // Enable 'Secure' flag only over HTTPS
    if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') {
        ini_set('session.cookie_secure', '1');
    }

    session_name(SESSION_NAME);
}

// ============================================================
// Create and return a PDO instance (singleton pattern)
// PDO is used everywhere — it supports prepared statements
// natively, which is the primary SQL-injection defence.
// ============================================================
function get_pdo(): PDO {
    static $pdo = null;

    if ($pdo === null) {
        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=%s',
            DB_HOST, DB_PORT, DB_NAME, DB_CHARSET
        );

        $options = [
            // Throw exceptions on error — never silently ignore failures
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            // Return results as associative arrays
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            // Enable emulated prepares for better compatibility
            PDO::ATTR_EMULATE_PREPARES   => true,
            // Persist the connection within the same PHP process
            PDO::ATTR_PERSISTENT         => false,
            // Enforce UTF-8 at the driver level
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
        ];

        try {
            $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
        } catch (PDOException $e) {
            // Log to server error log — NEVER expose DB details to the browser
            error_log('DB connection failed: ' . $e->getMessage());
            http_response_code(500);
            die('Service temporarily unavailable. Please try again later.');
        }
    }

    return $pdo;
}

// ============================================================
// Helper: redirect with an absolute URL
// ============================================================
function redirect(string $path): never {
    header('Location: ' . BASE_URL . '/' . ltrim($path, '/'));
    exit;
}

// ============================================================
// Helper: generate a cryptographically secure CSRF token
// stored in the session.  One token per session is sufficient
// for a traditional server-rendered app; rotate on use for
// higher security.
// ============================================================
function generate_csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32)); // 64 hex chars
    }
    return $_SESSION['csrf_token'];
}

// ============================================================
// Helper: validate the CSRF token submitted with a form.
// Uses hash_equals() to prevent timing-based attacks.
// ============================================================
function validate_csrf_token(string $submitted): bool {
    $stored = $_SESSION['csrf_token'] ?? '';
    // hash_equals is constant-time — prevents timing oracle attacks
    return $stored !== '' && hash_equals($stored, $submitted);
}

// ============================================================
// Helper: safely output text in HTML context (XSS prevention)
// ALWAYS use this when echoing user-supplied data.
// htmlspecialchars converts < > & " ' to HTML entities so
// injected <script> tags are rendered as plain text.
// ============================================================
function h(string $str): string {
    return htmlspecialchars($str, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// ============================================================
// Helper: get client IP (best-effort, proxies can spoof headers)
// ============================================================
function get_client_ip(): string {
    // X-Forwarded-For can be spoofed; use it only if you trust your proxy
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

// ============================================================
// Remember Me functionality
// Creates a secure "remember me" token for persistent login
// ============================================================
function create_remember_token(int $user_id): string {
    $pdo = get_pdo();
    $token = bin2hex(random_bytes(32)); // 64 char hex token
    $expires = date('Y-m-d H:i:s', time() + (REMEMBER_ME_DAYS * 86400));
    
    $stmt = $pdo->prepare(
        'INSERT INTO remember_tokens (user_id, token, expires_at) VALUES (:uid, :token, :expires)'
    );
    $stmt->execute([':uid' => $user_id, ':token' => $token, ':expires' => $expires]);
    
    return $token;
}

// ============================================================
// Validate and authenticate using a remember token
// Returns user data if valid, false otherwise
// ============================================================
function validate_remember_token(string $token): ?array {
    if (empty($token) || strlen($token) !== 64) {
        return null;
    }
    
    $pdo = get_pdo();
    
    // Find valid token - use aliases to avoid column name conflicts
    $stmt = $pdo->prepare(
        'SELECT rt.id as token_id, rt.user_id, u.id as user_id, u.username, u.email
           FROM remember_tokens rt
           JOIN users u ON rt.user_id = u.id
          WHERE rt.token = :token AND rt.expires_at > NOW()
          LIMIT 1'
    );
    $stmt->execute([':token' => $token]);
    $result = $stmt->fetch();
    
    if (!$result) {
        return null;
    }
    
    // Return user data - use user_id from the joined users table
    return [
        'id' => $result['user_id'],
        'username' => $result['username'],
        'email' => $result['email']
    ];
}

// ============================================================
// Delete a remember token (logout or token reuse)
// ============================================================
function delete_remember_token(string $token): void {
    $pdo = get_pdo();
    $stmt = $pdo->prepare('DELETE FROM remember_tokens WHERE token = :token');
    $stmt->execute([':token' => $token]);
}

// ============================================================
// Delete all remember tokens for a user (logout from all devices)
// ============================================================
function delete_all_user_tokens(int $user_id): void {
    $pdo = get_pdo();
    $stmt = $pdo->prepare('DELETE FROM remember_tokens WHERE user_id = :uid');
    $stmt->execute([':uid' => $user_id]);
}

// ============================================================
// Clean up expired remember tokens (call periodically)
// ============================================================
function cleanup_expired_tokens(): void {
    $pdo = get_pdo();
    $pdo->exec('DELETE FROM remember_tokens WHERE expires_at < NOW()');
}

// ============================================================
// Check if IP is rate limited for registration
// ============================================================
function is_registration_rate_limited(string $ip): bool {
    $pdo = get_pdo();
    $window_start = date('Y-m-d H:i:s', time() - REGISTRATION_WINDOW_SECS);
    
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM registration_attempts 
          WHERE ip_address = :ip AND attempted_at > :window'
    );
    $stmt->execute([':ip' => $ip, ':window' => $window_start]);
    $attempt_count = (int) $stmt->fetchColumn();
    
    return $attempt_count >= MAX_REGISTRATION_PER_IP;
}

// ============================================================
// Record a registration attempt
// ============================================================
function record_registration_attempt(string $ip, string $email): void {
    $pdo = get_pdo();
    $stmt = $pdo->prepare(
        'INSERT INTO registration_attempts (ip_address, email) VALUES (:ip, :email)'
    );
    $stmt->execute([':ip' => $ip, ':email' => $email]);
}
