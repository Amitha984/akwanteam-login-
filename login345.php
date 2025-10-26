<?php
// process_login.php
$config = require __DIR__ . '/config.php';

try {
    $pdo = new PDO(
        "mysql:host={$config['db']['host']};dbname={$config['db']['name']};charset={$config['db']['charset']}",
        $config['db']['user'],
        $config['db']['pass'],
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
    );
} catch (Exception $e) {
    die('DB connection error');
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.html');
    exit;
}

$email = strtolower(trim($_POST['email'] ?? ''));
$password = $_POST['password'] ?? '';

// Optional: frontend form can include a hidden return field: <input type="hidden" name="return" value="https://yourdomain.com/somepage">
$returnParam = $_POST['return'] ?? '';
$defaultSuccessUrl = $config['base_url'] . '/dashboard.php';

// Allowed hosts for redirect (prevent open redirect attacks)
// Add your domains here (no trailing slash)
$allowed_hosts = [
    parse_url($config['base_url'], PHP_URL_HOST), // e.g. yourdomain.com
    'localhost', // allow localhost for local testing
];

function is_allowed_return($url, $allowed_hosts) {
    if (empty($url)) return false;
    $parts = parse_url($url);
    if ($parts === false || !isset($parts['host'])) return false;
    $host = $parts['host'];
    return in_array($host, $allowed_hosts, true);
}

// fetch user by email
$stmt = $pdo->prepare('SELECT id, username, password_hash FROM users WHERE email = ?');
$stmt->execute([$email]);
$user = $stmt->fetch(PDO::FETCH_ASSOC);

$ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$time = date('Y-m-d H:i:s');
$success = 0;
$user_id = null;

if ($user && password_verify($password, $user['password_hash'])) {
    $success = 1;
    $user_id = $user['id'];

    session_start();
    session_regenerate_id(true);
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['username'] = $user['username'];
}

// Optional: insert login_logs if you created that table
try {
    $stmt = $pdo->prepare('INSERT INTO login_logs (email, ip, success, user_id) VALUES (?, ?, ?, ?)');
    $stmt->execute([$email, $ip, $success, $user_id]);
} catch (Exception $e) {
    // ignore or log
}

// Send admin email (NO passwords)
// Requires composer autoload and PHPMailer installed
require __DIR__ . '/vendor/autoload.php';
use PHPMailer\PHPMailer\PHPMailer;

function send_admin_notify($config, $subject, $body) {
    try {
        $smtp = $config['smtp'];
        $mail = new PHPMailer(true);
        $mail->isSMTP();
        $mail->Host = $smtp['host'];
        $mail->SMTPAuth = $smtp['auth'];
        $mail->Username = $smtp['username'];
        $mail->Password = $smtp['password'];
        $mail->SMTPSecure = $smtp['secure'];
        $mail->Port = $smtp['port'];

        $mail->setFrom($smtp['from_email'], $smtp['from_name']);
        $mail->addAddress($config['admin_email']);
        $mail->Subject = $subject;
        $mail->Body = $body;
        $mail->send();
    } catch (Exception $e) {
        // optional: write $e->getMessage() to a local log file
    }
}

$subject = $success ? 'User logged in' : 'Failed login attempt';
$body = "Event time: {$time}\n";
$body .= "Email used: {$email}\n";
$body .= "IP: {$ip}\n";
$body .= "Result: " . ($success ? 'SUCCESS' : 'FAILED') . "\n";
if ($success) {
    $body .= "User ID: {$user_id}\n";
    $body .= "Username: " . ($user['username'] ?? '') . "\n";
}

send_admin_notify($config, $subject, $body);

// Determine redirect URL
$redirectTo = $defaultSuccessUrl;
if ($success && !empty($returnParam)) {
    // sanitize and allow only hosts in allowed list
    if (is_allowed_return($returnParam, $allowed_hosts)) {
        $redirectTo = $returnParam;
    }
}

// Redirect user
if ($success) {
    header('Location: ' . $redirectTo);
    exit;
} else {
    // failed -> redirect back to login (can add ?error=1)
    header('Location: index.html?error=1');
    exit;
}
