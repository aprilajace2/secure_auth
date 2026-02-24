<?php
// ============================================================
// dashboard.php — Protected page; only accessible when logged in
// ============================================================

require_once __DIR__ . '/config.php';

configure_session();
session_start();

// ----------------------------------------------------------
// SESSION VALIDATION
// 1. Must have a user_id in session
// 2. Session must not have timed out (idle timeout)
// 3. IP & User-Agent fingerprint must match (anti-hijacking)
//    Note: IP check can break on mobile networks; remove
//    if you prioritise UX over this extra check.
// ----------------------------------------------------------
$session_valid = true;

if (empty($_SESSION['user_id'])) {
    $session_valid = false;
}

// Idle timeout check
if ($session_valid && (time() - ($_SESSION['last_activity'] ?? 0)) > SESSION_LIFETIME) {
    $session_valid = false;
}

// Basic session-hijack fingerprint check
if ($session_valid) {
    $current_ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    if (($_SESSION['user_agent'] ?? '') !== $current_ua) {
        $session_valid = false;
    }
    if (($_SESSION['ip_address'] ?? '') !== get_client_ip()) {
        $session_valid = false;
    }
}

if (!$session_valid) {
    // Destroy the suspect session completely
    session_unset();
    session_destroy();
    redirect('login.php');
}

// Update last activity timestamp
$_SESSION['last_activity'] = time();

// Fetch fresh user data from DB — do NOT trust session for display
$pdo  = get_pdo();
$stmt = $pdo->prepare('SELECT id, username, email, created_at FROM users WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $_SESSION['user_id']]);
$user = $stmt->fetch();

if (!$user) {
    // User no longer exists
    session_unset();
    session_destroy();
    redirect('login.php');
}

$csrf_token   = generate_csrf_token();
$session_age  = round((time() - $_SESSION['login_time']) / 60);
$member_since = date('F j, Y', strtotime($user['created_at']));
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard — SecureAuth</title>
    <link rel="stylesheet" href="dashboard.css">
</head>
<body>

<nav class="topbar">
    <div class="topbar-brand">🔐 SecureAuth</div>
    <div class="topbar-user">
        <span class="user-badge">👤 <?= h($user['username']) ?></span>
        <!-- Logout uses POST + CSRF to prevent logout CSRF attacks -->
        <form method="POST" action="logout.php" style="display:inline">
            <input type="hidden" name="csrf_token" value="<?= h($csrf_token) ?>">
            <button type="submit" class="btn-logout">Sign Out</button>
        </form>
    </div>
</nav>

<main class="dashboard-main">
    <header class="dash-header">
        <h1>Hello, <?= h($user['username']) ?> 👋</h1>
        <p class="dash-subtitle">You're securely logged in. Here's your session info.</p>
    </header>

    <div class="cards-grid">
        <div class="info-card">
            <div class="card-icon">👤</div>
            <div class="card-body">
                <h3>Account Details</h3>
                <table class="info-table">
                    <tr><th>User ID</th><td><?= h((string)$user['id']) ?></td></tr>
                    <tr><th>Username</th><td><?= h($user['username']) ?></td></tr>
                    <tr><th>Email</th><td><?= h($user['email']) ?></td></tr>
                    <tr><th>Member Since</th><td><?= h($member_since) ?></td></tr>
                </table>
            </div>
        </div>

        <div class="info-card">
            <div class="card-icon">🛡</div>
            <div class="card-body">
                <h3>Session Security</h3>
                <table class="info-table">
                    <tr><th>Session Age</th><td><?= h((string)$session_age) ?> minute(s)</td></tr>
                    <tr><th>Timeout</th><td>30 minutes idle</td></tr>
                    <tr><th>IP Address</th><td><?= h(get_client_ip()) ?></td></tr>
                    <tr><th>CSRF Protected</th><td>✅ Yes</td></tr>
                </table>
            </div>
        </div>

        <div class="info-card security-summary">
            <div class="card-icon">✅</div>
            <div class="card-body">
                <h3>Security Checklist</h3>
                <ul class="checklist">
                    <li>✅ Password stored as bcrypt hash</li>
                    <li>✅ SQL injection prevented (PDO prepared statements)</li>
                    <li>✅ XSS prevented (htmlspecialchars on all output)</li>
                    <li>✅ CSRF tokens on all forms</li>
                    <li>✅ Session ID regenerated on login</li>
                    <li>✅ Idle session timeout active</li>
                    <li>✅ Brute-force lockout active</li>
                    <li>✅ HTTPOnly session cookie</li>
                </ul>
            </div>
        </div>
    </div>
</main>

</body>
</html>
