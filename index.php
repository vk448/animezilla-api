

<?php
// MUST be first (no output before this)

// Set session cookie params FIRST
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',   // IMPORTANT
    'secure' => false,
    'httponly' => true,
    'samesite' => 'None'
]);

// Start session ONCE
session_set_cookie_params([...]);
session_start();
ini_set('session.cookie_secure', 0);
ini_set('session.use_only_cookies', 1);
ini_set('session.cookie_httponly', 1);
header('Cache-Control: no-cache, no-store, must-revalidate');
header('Pragma: no-cache');
header('Expires: 0');

// Regenerate session safely (only once)
if (!isset($_SESSION['init'])) {
    $_SESSION['init'] = true;
}

/* ================= CONFIG ================= */
define('USERS_FILE', 'users.json');
define('DATA_FILE',  'data.json');
define('ENV_FILE',   __DIR__ . '/.env');
define('BAN_FILE',   'banned_ips.json');
define('IMAGES_DIR', __DIR__ . '/uploads/images');
define('SESSION_TIMEOUT', 3600);

// Brute-force protection: max attempts before IP ban
define('MAX_API_ATTEMPTS', 10);
define('BAN_DURATION',     3600); // 1 hour ban

/* ================= CREATE UPLOADS DIRECTORY ================= */
if (!is_dir(IMAGES_DIR)) {
    mkdir(IMAGES_DIR, 0755, true);
}

/* ================= IP BAN CHECK ================= */
function getClientIP() {
    $headers = ['HTTP_X_FORWARDED_FOR','HTTP_X_REAL_IP','REMOTE_ADDR'];
    foreach ($headers as $h) {
        if (!empty($_SERVER[$h])) {
            $ip = trim(explode(',', $_SERVER[$h])[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
        }
    }
    return '0.0.0.0';
}

function isBanned($ip = null) {
    $ip   = $ip ?? getClientIP();
    $bans = readJSON(BAN_FILE);
    if (!isset($bans[$ip])) return false;
    if (time() < $bans[$ip]['until']) return true;
    // Expired ban — remove it
    unset($bans[$ip]);
    writeJSON(BAN_FILE, $bans);
    return false;
}

function recordFailedAPIAttempt($ip = null) {
    $ip   = $ip ?? getClientIP();
    $bans = readJSON(BAN_FILE);

    if (!isset($bans[$ip])) {
        $bans[$ip] = ['attempts' => 0, 'until' => 0, 'first_attempt' => time()];
    }

    $bans[$ip]['attempts']++;

    if ($bans[$ip]['attempts'] >= MAX_API_ATTEMPTS) {
        $bans[$ip]['until']    = time() + BAN_DURATION;
        $bans[$ip]['attempts'] = 0; // Reset for next ban window
    }

    writeJSON(BAN_FILE, $bans);
}

/* ================= ENV LOADER ================= */
function env($key, $default = null) {
    if (!file_exists(ENV_FILE)) return $default;
    $cache = &$GLOBALS['env_cache'];
    if (!isset($cache)) {
        $cache = [];
        foreach (file(ENV_FILE) as $line) {
            $line = trim($line);
            if (empty($line) || $line[0] === '#' || strpos($line,'=') === false) continue;
            list($k, $v) = explode('=', $line, 2);
            $cache[trim($k)] = trim($v);
        }
    }
    return $cache[$key] ?? $default;
}

function writeEnv($key, $value) {
    $lines   = file_exists(ENV_FILE) ? file(ENV_FILE, FILE_IGNORE_NEW_LINES) : [];
    $found   = false;
    $escaped = str_replace(["\r","\n"], '', $value);

    foreach ($lines as &$line) {
        if (strpos($line, "$key=") === 0) {
            $line  = "$key=$escaped";
            $found = true;
            break;
        }
    }
    unset($line);

    if (!$found) $lines[] = "$key=$escaped";

    file_put_contents(ENV_FILE, implode("\n", $lines) . "\n");

    // Clear the env cache so next env() call re-reads the file
    unset($GLOBALS['env_cache']);
}

function removeEnvKeysForUser($emailKey) {
    // Remove USER_{HASH}_EMAIL, USER_{HASH}_PASSWORD, USER_{HASH}_APIKEY
    if (!file_exists(ENV_FILE)) return;
    $lines   = file(ENV_FILE, FILE_IGNORE_NEW_LINES);
    $prefix  = 'USER_' . $emailKey . '_';
    $filtered = array_filter($lines, function($line) use ($prefix) {
        return strpos(trim($line), $prefix) !== 0;
    });
    file_put_contents(ENV_FILE, implode("\n", array_values($filtered)) . "\n");
    unset($GLOBALS['env_cache']);
}

/* ================= IMAGE HANDLING ================= */
function saveUploadedImage($file) {
    if (!isset($file['tmp_name']) || !file_exists($file['tmp_name'])) return null;
    
    $ext = pathinfo($file['name'], PATHINFO_EXTENSION);
    $allowed = ['jpg', 'jpeg', 'png', 'gif', 'webp'];
    if (!in_array(strtolower($ext), $allowed)) return null;
    
    $filename = uniqid('anime_') . '.' . $ext;
    $filepath = IMAGES_DIR . '/' . $filename;
    
    if (move_uploaded_file($file['tmp_name'], $filepath)) {
        return 'uploads/images/' . $filename;
    }
    return null;
}

function downloadAndSaveImage($imageUrl) {
    $url = filter_var($imageUrl, FILTER_VALIDATE_URL);
    if (!$url) return null;
    
    // Download image
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
    ]);
    
    $imageData = curl_exec($ch);
    curl_close($ch);
    
    if (!$imageData) return null;
    
    // Get extension from URL or default to jpg
    $ext = pathinfo(parse_url($url, PHP_URL_PATH), PATHINFO_EXTENSION);
    if (!in_array(strtolower($ext), ['jpg', 'jpeg', 'png', 'gif', 'webp'])) {
        $ext = 'jpg';
    }
    
    $filename = uniqid('anime_') . '.' . $ext;
    $filepath = IMAGES_DIR . '/' . $filename;
    
    if (file_put_contents($filepath, $imageData)) {
        return 'uploads/images/' . $filename;
    }
    return null;
}

/* ================= CSRF ================= */
function generateCSRFToken() {
    if (empty($_SESSION['csrf_token']))
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}
function verifyCSRFToken($token) {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

/* ================= INPUT VALIDATION ================= */
function sanitizeInput($input) {
    return trim(htmlspecialchars($input, ENT_QUOTES, 'UTF-8'));
}
function validateEmail($email) {
    $e = sanitizeInput($email);
    return filter_var($e, FILTER_VALIDATE_EMAIL) ? $e : null;
}
function validatePassword($password) {
    return (strlen($password) >= 6) ? $password : null;
}
function validateURL($url) {
    $u = sanitizeInput($url);
    return filter_var($u, FILTER_VALIDATE_URL) ? $u : null;
}

/* ================= EMAIL → ENV KEY ================= */
function emailToKey($email) {
    // Creates a safe uppercase key from email, e.g. user@example.com → USER_X4F2A_EMAIL
    return strtoupper(substr(md5($email), 0, 5));
}

/* ================= SESSION ================= */
function isLoggedIn() {
    if (!isset($_SESSION['user'])) return false;
    if (isset($_SESSION['last_activity']) &&
        (time() - $_SESSION['last_activity']) > SESSION_TIMEOUT) {
        session_destroy(); return false;
    }
    $_SESSION['last_activity'] = time();
    return true;
}
function isAdmin() {
    return isset($_SESSION['admin']) && (
        !isset($_SESSION['last_activity']) ||
        (time() - $_SESSION['last_activity']) <= SESSION_TIMEOUT
    );
}
function logout() {
    session_destroy();
    header("Location: index.php"); exit;
}

/* ================= FILE OPERATIONS ================= */
function initializeFiles() {
    foreach ([USERS_FILE, DATA_FILE, BAN_FILE] as $f) {
        if (!file_exists($f)) file_put_contents($f, json_encode([], JSON_PRETTY_PRINT));
    }
    if (!file_exists(ENV_FILE)) {
        file_put_contents(ENV_FILE,
            "# AnimeZilla Configuration\n" .
            "ADMIN_EMAIL=admin@animezilla.com\n" .
            "ADMIN_PASSWORD=change_me_please\n" .
            "ADMIN_APIKEY=\n"
        );
    }
}
function readJSON($file) {
    if (!file_exists($file)) return [];
    $c = file_get_contents($file);
    return $c ? json_decode($c, true) ?? [] : [];
}
function writeJSON($file, $data) {
    $tmp = $file . '.tmp';
    if (file_put_contents($tmp, json_encode($data, JSON_PRETTY_PRINT)) === false) return false;
    return rename($tmp, $file);
}

/* ================= API KEY GENERATOR ================= */
function generateApiKey() {
    return 'AZ-' . strtoupper(bin2hex(random_bytes(16)));
}

/* ================= INIT ================= */
initializeFiles();
$messages = [];
$errors   = [];

/* ================= LOGOUT ================= */
if (isset($_GET['logout'])) logout();

/* ================= ADMIN LOGIN ================= */
if (isset($_POST['admin_login'])) {
    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $errors[] = "❌ Security token expired. Please try again.";
    } else {
        $email    = validateEmail($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';

        if (!$email || !$password) {
            $errors[] = "❌ Email and password required";
        } elseif ($email === env('ADMIN_EMAIL') && $password === env('ADMIN_PASSWORD')) {
            $_SESSION['admin']         = true;
            $_SESSION['last_activity'] = time();
            
            // Generate admin API key if not exists
            $adminApiKey = env('ADMIN_APIKEY');
            if (empty($adminApiKey)) {
                $adminApiKey = generateApiKey();
                writeEnv('ADMIN_APIKEY', $adminApiKey);
            }
            $_SESSION['admin_api_key'] = $adminApiKey;
            
            header("Location: index.php"); exit;
        } else {
            $errors[] = "❌ Invalid admin credentials";
            sleep(2);
        }
    }
}

/* ================= USER REGISTER ================= */
if (isset($_POST['register'])) {
    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $errors[] = "❌ Security token expired. Please try again.";
    } else {
        $email    = validateEmail($_POST['email'] ?? '');
        $name     = sanitizeInput($_POST['name'] ?? '');
        $password = $_POST['password'] ?? '';

        if (!$email)                      $errors[] = "❌ Invalid email format";
        elseif (empty($name))             $errors[] = "❌ Name is required";
        elseif (!validatePassword($password)) $errors[] = "❌ Password must be at least 6 characters";
        else {
            $users = readJSON(USERS_FILE);
            $exists = false;
            foreach ($users as $u) {
                if ($u['email'] === $email) { $exists = true; break; }
            }

            if ($exists) {
                $errors[] = "❌ Email already registered";
            } else {
                $users[] = [
                    "email"      => $email,
                    "name"       => $name,
                    "password"   => password_hash($password, PASSWORD_BCRYPT),
                    // Store plain password temporarily for .env saving on approval
                    "plain_pass" => $password,
                    "status"     => "pending",
                    "api_key"    => null,
                    "created_at" => date('Y-m-d H:i:s')
                ];
                if (writeJSON(USERS_FILE, $users))
                    $messages[] = "⏳ Registration request sent! Waiting for Admin approval.";
                else
                    $errors[] = "❌ Registration failed. Please try again.";
            }
        }
    }
}

/* ================= USER LOGIN ================= */
if (isset($_POST['login'])) {
    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $errors[] = "❌ Security token expired. Please try again.";
    } else {
        $email    = validateEmail($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';

        if (!$email || !$password) {
            $errors[] = "❌ Email and password required";
        } else {
            $users = readJSON(USERS_FILE);
            $found = false;

            foreach ($users as $user) {
                if ($user['email'] === $email) {
                    $found = true;
                    if ($user['status'] === 'pending') {
                        $errors[] = "⏳ Your registration request is still pending admin approval.";
                    } elseif ($user['status'] === 'rejected') {
                        $errors[] = "❌ Your registration request was rejected by admin.";
                    } elseif (password_verify($password, $user['password'])) {
                        $_SESSION['user']          = $email;
                        $_SESSION['user_name']     = $user['name'];
                        $_SESSION['api_key']       = $user['api_key'];
                        $_SESSION['last_activity'] = time();
                        header("Location: index.php"); exit;
                    } else {
                        $errors[] = "❌ Invalid password";
                        sleep(1);
                    }
                    break;
                }
            }
            if (!$found) { $errors[] = "❌ Email not found"; sleep(1); }
        }
    }
}

/* ================= ADMIN: APPROVE ================= */
if (isset($_GET['approve']) && isAdmin()) {
    $email = sanitizeInput($_GET['approve']);
    $users = readJSON(USERS_FILE);
    foreach ($users as &$user) {
        if ($user['email'] === $email && $user['status'] === 'pending') {
            $apiKey            = generateApiKey();
            $user['status']    = 'approved';
            $user['api_key']   = $apiKey;
            $user['approved_at'] = date('Y-m-d H:i:s');

            // Save credentials to .env
            $key = emailToKey($email);
            writeEnv("USER_{$key}_EMAIL",    $email);
            writeEnv("USER_{$key}_PASSWORD", $user['plain_pass']);
            writeEnv("USER_{$key}_APIKEY",   $apiKey);

            // Remove plain password from JSON (security)
            unset($user['plain_pass']);
            break;
        }
    }
    unset($user);
    writeJSON(USERS_FILE, $users);
    $messages[] = "✅ User approved and API key generated!";
    header("Location: index.php"); exit;
}

/* ================= ADMIN: REJECT ================= */
if (isset($_GET['reject']) && isAdmin()) {
    $email = sanitizeInput($_GET['reject']);
    $users = readJSON(USERS_FILE);

    // Remove env keys if they exist
    removeEnvKeysForUser(emailToKey($email));

    $users = array_values(array_filter($users, fn($u) => $u['email'] !== $email));
    writeJSON(USERS_FILE, $users);
    header("Location: index.php"); exit;
}

/* ================= ADD DATA (User) ================= */
if (isset($_POST['add']) && isLoggedIn()) {
    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $errors[] = "❌ Security token expired. Please try again.";
    } else {
        $name  = sanitizeInput($_POST['name'] ?? '');
        $image = null;

        // Check if file upload or URL
        if (!empty($_FILES['image_file']['name'])) {
            // Direct upload
            $image = saveUploadedImage($_FILES['image_file']);
            if (!$image) $errors[] = "❌ Invalid image file or type";
        } elseif (!empty($_POST['image_url'])) {
            // Download from URL
            $url = validateURL($_POST['image_url'] ?? '');
            if (!$url) {
                $errors[] = "❌ Invalid image URL";
            } else {
                $image = downloadAndSaveImage($url);
                if (!$image) $errors[] = "❌ Failed to download image from URL";
            }
        }

        if (empty($name)) {
            $errors[] = "❌ Anime name required";
        } elseif (!$image) {
            if (empty($errors)) $errors[] = "❌ Valid image file or URL required";
        } else {
            $data   = readJSON(DATA_FILE);
            $data[] = [
                "id"         => uniqid(),
                "name"       => $name,
                "image"      => $image,
                "added_by"   => $_SESSION['user'],
                "created_at" => date('Y-m-d H:i:s')
            ];
            if (writeJSON(DATA_FILE, $data))
                $messages[] = "✨ Anime added successfully!";
            else
                $errors[] = "❌ Failed to add anime. Please try again.";
        }
    }
}

/* ================= ADD DATA (Admin) ================= */
if (isset($_POST['add_admin']) && isAdmin()) {
    if (!verifyCSRFToken($_POST['csrf_token'] ?? '')) {
        $errors[] = "❌ Security token expired. Please try again.";
    } else {
        $name  = sanitizeInput($_POST['name_admin'] ?? '');
        $image = null;

        // Check if file upload or URL
        if (!empty($_FILES['image_file_admin']['name'])) {
            // Direct upload
            $image = saveUploadedImage($_FILES['image_file_admin']);
            if (!$image) $errors[] = "❌ Invalid image file or type";
        } elseif (!empty($_POST['image_url_admin'])) {
            // Download from URL
            $url = validateURL($_POST['image_url_admin'] ?? '');
            if (!$url) {
                $errors[] = "❌ Invalid image URL";
            } else {
                $image = downloadAndSaveImage($url);
                if (!$image) $errors[] = "❌ Failed to download image from URL";
            }
        }

        if (empty($name)) {
            $errors[] = "❌ Anime name required";
        } elseif (!$image) {
            if (empty($errors)) $errors[] = "❌ Valid image file or URL required";
        } else {
            $data   = readJSON(DATA_FILE);
            $data[] = [
                "id"         => uniqid(),
                "name"       => $name,
                "image"      => $image,
                "added_by"   => env('ADMIN_EMAIL', 'admin'),
                "created_at" => date('Y-m-d H:i:s')
            ];
            if (writeJSON(DATA_FILE, $data))
                $messages[] = "✨ Anime added successfully!";
            else
                $errors[] = "❌ Failed to add anime. Please try again.";
        }
    }
}

/* ================= API ENDPOINT ================= */
if (isset($_GET['api'])) {
    $ip = getClientIP();

    // Check if IP is banned
    if (isBanned($ip)) {
        header("Content-Type: application/json");
        http_response_code(403);
        echo json_encode([
            "error"   => "Forbidden",
            "message" => "Your IP has been temporarily banned due to too many failed attempts.",
            "retry_after" => "1 hour"
        ]);
        exit;
    }

    $apiKey = $_SERVER['HTTP_X_API_KEY']
           ?? $_GET['key']
           ?? null;

    if (!$apiKey) {
        recordFailedAPIAttempt($ip);
        header("Content-Type: application/json");
        http_response_code(401);
        echo json_encode([
            "error"   => "Unauthorized",
            "message" => "API key required. Pass via X-Api-Key header or ?key= parameter."
        ]);
        exit;
    }

    // Check admin API key
    $adminApiKey = env('ADMIN_APIKEY');
    if ($apiKey === $adminApiKey) {
        header("Content-Type: application/json");
        echo json_encode([
            "authenticated_as" => env('ADMIN_EMAIL', 'admin'),
            "role"             => "admin",
            "data"             => readJSON(DATA_FILE)
        ]);
        exit;
    }

    // Validate API key against users
    $users    = readJSON(USERS_FILE);
    $validUser = null;
    foreach ($users as $u) {
        if (isset($u['api_key']) && $u['api_key'] === $apiKey && $u['status'] === 'approved') {
            $validUser = $u; break;
        }
    }

    if (!$validUser) {
        recordFailedAPIAttempt($ip);
        header("Content-Type: application/json");
        http_response_code(401);
        echo json_encode([
            "error"   => "Unauthorized",
            "message" => "Invalid or expired API key."
        ]);
        exit;
    }

    header("Content-Type: application/json");
    echo json_encode([
        "authenticated_as" => $validUser['email'],
        "role"             => "user",
        "data"             => readJSON(DATA_FILE)
    ]);
    exit;
}

$csrfToken = generateCSRFToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>⚡ AnimeZilla</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@400;600;700&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
<style>
:root {
    --bg:        #050508;
    --surface:   #0d0d14;
    --surface2:  #13131e;
    --border:    rgba(0,210,255,0.15);
    --accent:    #00d2ff;
    --accent2:   #7b2fff;
    --red:       #ff3c5f;
    --green:     #00ff94;
    --yellow:    #ffd166;
    --text:      #e8e8f0;
    --muted:     rgba(232,232,240,0.45);
    --glow:      0 0 20px rgba(0,210,255,0.25);
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

body {
    font-family: 'Rajdhani', sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    display: flex;
    justify-content: center;
    align-items: center;
    padding: 20px;
    background-image:
        radial-gradient(ellipse 80% 50% at 50% -20%, rgba(123,47,255,0.18) 0%, transparent 60%),
        radial-gradient(ellipse 60% 40% at 80% 80%, rgba(0,210,255,0.08) 0%, transparent 50%);
}

/* Scanline overlay */
body::before {
    content:'';
    position:fixed;inset:0;
    background: repeating-linear-gradient(
        0deg,
        transparent,
        transparent 2px,
        rgba(0,0,0,0.04) 2px,
        rgba(0,0,0,0.04) 4px
    );
    pointer-events:none;
    z-index:9999;
}

.card {
    width: 100%;
    max-width: 600px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 36px 32px;
    box-shadow: 0 24px 64px rgba(0,0,0,0.6), var(--glow);
    position: relative;
    overflow: hidden;
}
.card::before {
    content:'';
    position:absolute;
    top:0;left:0;right:0;
    height:2px;
    background: linear-gradient(90deg, transparent, var(--accent2), var(--accent), transparent);
}

.logo {
    display:flex;align-items:center;gap:10px;
    margin-bottom:28px;
}
.logo-icon {
    width:40px;height:40px;
    background: linear-gradient(135deg,var(--accent2),var(--accent));
    border-radius:10px;
    display:flex;align-items:center;justify-content:center;
    font-size:20px;
    box-shadow:0 0 20px rgba(0,210,255,0.4);
}
.logo-text {
    font-size:26px;font-weight:700;letter-spacing:2px;
    background: linear-gradient(90deg,var(--accent),var(--accent2));
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
    background-clip:text;
}

.section-label {
    font-family:'Space Mono',monospace;
    font-size:10px;letter-spacing:3px;
    color:var(--muted);
    text-transform:uppercase;
    margin-bottom:14px;
    display:flex;align-items:center;gap:8px;
}
.section-label::after {
    content:'';flex:1;height:1px;
    background:var(--border);
}

h3 {
    font-size:20px;font-weight:700;
    color:var(--accent);
    margin-bottom:16px;
    letter-spacing:1px;
}

/* Alerts */
.alert { padding:12px 14px;border-radius:8px;font-size:14px;font-weight:600;margin-bottom:8px; }
.alert-success { background:rgba(0,255,148,0.08);color:var(--green);border:1px solid rgba(0,255,148,0.2); }
.alert-error   { background:rgba(255,60,95,0.08);color:var(--red);border:1px solid rgba(255,60,95,0.2); }
.alerts { margin-bottom:20px; }

/* Forms */
.field { margin-bottom:12px; }
label { display:block;font-size:12px;letter-spacing:1px;color:var(--muted);margin-bottom:5px;font-family:'Space Mono',monospace; }

input[type=email],
input[type=password],
input[type=text],
input[type=url],
input[type=file] {
    width:100%;
    padding:11px 14px;
    background:rgba(255,255,255,0.04);
    border:1px solid var(--border);
    border-radius:8px;
    color:var(--text);
    font-family:'Rajdhani',sans-serif;
    font-size:15px;font-weight:600;
    transition:.2s;
}
input[type=file] { padding: 8px 14px; }
input:focus {
    outline:none;
    border-color:var(--accent);
    background:rgba(0,210,255,0.05);
    box-shadow:0 0 0 3px rgba(0,210,255,0.1);
}
input::placeholder { color:var(--muted);font-weight:400; }

.btn {
    width:100%;padding:13px;
    border:none;border-radius:8px;
    font-family:'Rajdhani',sans-serif;
    font-size:15px;font-weight:700;letter-spacing:2px;
    text-transform:uppercase;cursor:pointer;
    transition:.2s;
    position:relative;overflow:hidden;
}
.btn-primary {
    background:linear-gradient(90deg,var(--accent2),var(--accent));
    color:#fff;
    box-shadow:0 4px 20px rgba(0,210,255,0.25);
}
.btn-primary:hover { transform:translateY(-2px);box-shadow:0 8px 28px rgba(0,210,255,0.4); }
.btn-primary:active { transform:translateY(0); }
.btn-secondary {
    background:rgba(255,255,255,0.05);
    border:1px solid var(--border);
    color:var(--text);
}
.btn-secondary:hover { background:rgba(255,255,255,0.09);border-color:var(--accent); }

.btn-danger {
    background:rgba(255,60,95,0.12);
    border:1px solid rgba(255,60,95,0.3);
    color:var(--red);
    padding:7px 14px;
    width:auto;font-size:12px;
    border-radius:6px;letter-spacing:1px;
}
.btn-danger:hover { background:rgba(255,60,95,0.22); }

.btn-approve {
    background:rgba(0,255,148,0.1);
    border:1px solid rgba(0,255,148,0.3);
    color:var(--green);
    padding:7px 14px;
    width:auto;font-size:12px;
    border-radius:6px;letter-spacing:1px;
}
.btn-approve:hover { background:rgba(0,255,148,0.2); }

hr { border:none;height:1px;background:var(--border);margin:24px 0; }

/* Tabs */
.tabs { display:flex;gap:6px;margin-bottom:20px;flex-wrap:wrap; }
.tab {
    flex:1;min-width:100px;padding:9px;
    background:rgba(255,255,255,0.04);
    border:1px solid var(--border);
    border-radius:8px;
    color:var(--muted);
    font-family:'Rajdhani',sans-serif;font-size:13px;font-weight:700;
    letter-spacing:1px;text-transform:uppercase;
    cursor:pointer;transition:.2s;
}
.tab.active, .tab:hover {
    background:rgba(0,210,255,0.1);
    border-color:var(--accent);
    color:var(--accent);
}

/* User cards */
.user-card {
    background:var(--surface2);
    border:1px solid var(--border);
    border-radius:10px;
    padding:14px 16px;
    margin-bottom:10px;
    display:flex;
    justify-content:space-between;
    align-items:center;
    gap:10px;
    flex-wrap:wrap;
}
.user-card-info { flex:1;min-width:0; }
.user-card-info .name { font-weight:700;font-size:15px; }
.user-card-info .email { font-size:12px;color:var(--muted);font-family:'Space Mono',monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap; }
.user-card-info .meta { font-size:11px;color:var(--muted);margin-top:3px; }
.badge {
    font-size:10px;font-weight:700;letter-spacing:1px;
    padding:3px 8px;border-radius:4px;white-space:nowrap;
    font-family:'Space Mono',monospace;
}
.badge-pending  { background:rgba(255,209,102,0.12);color:var(--yellow);border:1px solid rgba(255,209,102,0.3); }
.badge-approved { background:rgba(0,255,148,0.1);color:var(--green);border:1px solid rgba(0,255,148,0.2); }
.actions { display:flex;gap:6px;flex-wrap:wrap;align-items:center; }

/* Welcome header */
.welcome-bar {
    display:flex;justify-content:space-between;align-items:center;
    background:rgba(0,210,255,0.06);
    border:1px solid rgba(0,210,255,0.15);
    border-radius:10px;padding:12px 16px;
    margin-bottom:20px;
    flex-wrap:wrap;
}
.welcome-bar .greet { font-size:14px;font-weight:600;color:var(--accent); }
.welcome-bar .email { font-size:11px;color:var(--muted);font-family:'Space Mono',monospace; }

/* API key display */
.apikey-box {
    background:var(--surface2);
    border:1px solid rgba(123,47,255,0.3);
    border-radius:8px;
    padding:12px 14px;
    font-family:'Space Mono',monospace;
    font-size:11px;
    color:var(--accent2);
    letter-spacing:1px;
    word-break:break-all;
    margin-top:10px;
    position:relative;
}
.apikey-label { font-size:10px;color:var(--muted);margin-bottom:6px;letter-spacing:2px; }

/* Link */
a.link { color:var(--accent);font-weight:600;text-decoration:none; }
a.link:hover { color:var(--accent2); }

/* Tabs JS */
.tab-panel { display:none; }
.tab-panel.active { display:block; }

.no-data { text-align:center;padding:20px;color:var(--muted);font-size:14px; }

/* Logout btn */
.logout-btn {
    display:inline-flex;align-items:center;gap:6px;
    background:rgba(255,60,95,0.1);
    border:1px solid rgba(255,60,95,0.25);
    color:var(--red);
    padding:8px 16px;border-radius:8px;
    font-family:'Rajdhani',sans-serif;font-size:13px;font-weight:700;
    letter-spacing:1px;text-decoration:none;cursor:pointer;
    text-transform:uppercase;transition:.2s;
}
.logout-btn:hover { background:rgba(255,60,95,0.2); }

/* Image upload tabs */
.upload-tabs { display:flex;gap:8px;margin-bottom:16px; }
.upload-tab-btn {
    flex:1;padding:8px;background:rgba(255,255,255,0.04);border:1px solid var(--border);
    border-radius:6px;color:var(--muted);cursor:pointer;font-size:12px;font-weight:600;
    transition:.2s;
}
.upload-tab-btn.active {
    background:rgba(0,210,255,0.1);border-color:var(--accent);color:var(--accent);
}
.upload-method { display:none; }
.upload-method.active { display:block; }
</style>
</head>
<body>

<div class="card">
    <div class="logo">
        <div class="logo-icon">⚡</div>
        <span class="logo-text">ANIMEZILLA</span>
    </div>

    <!-- Messages -->
    <?php if (!empty($messages) || !empty($errors)): ?>
    <div class="alerts">
        <?php foreach ($messages as $m): ?>
            <div class="alert alert-success"><?= $m ?></div>
        <?php endforeach; ?>
        <?php foreach ($errors as $e): ?>
            <div class="alert alert-error"><?= $e ?></div>
        <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <?php /* ============ NOT LOGGED IN ============ */
    if (!isLoggedIn() && !isAdmin()): ?>

        <!-- TABS -->
        <div class="tabs">
            <button class="tab active" onclick="switchTab('admin',this)">🔑 Admin</button>
            <button class="tab" onclick="switchTab('login',this)">🚀 Login</button>
            <button class="tab" onclick="switchTab('register',this)">📝 Member</button>
        </div>

        <!-- Admin Login -->
        <div id="tab-admin" class="tab-panel active">
            <div class="section-label">Admin Access</div>
            <form method="POST">
                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                <div class="field">
                    <label>Email</label>
                    <input type="email" name="email" placeholder="admin@animezilla.com" required>
                </div>
                <div class="field">
                    <label>Password</label>
                    <input type="password" name="password" placeholder="••••••••" required>
                </div>
                <button type="submit" name="admin_login" class="btn btn-primary">Login as Admin</button>
            </form>
        </div>

        <!-- User Login -->
        <div id="tab-login" class="tab-panel">
            <div class="section-label">Member Login</div>
            <form method="POST">
                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                <div class="field">
                    <label>Email</label>
                    <input type="email" name="email" placeholder="you@example.com" required>
                </div>
                <div class="field">
                    <label>Password</label>
                    <input type="password" name="password" placeholder="••••••••" required>
                </div>
                <button type="submit" name="login" class="btn btn-primary">Login</button>
            </form>
            <p style="text-align:center;margin-top:14px;font-size:13px;color:var(--muted)">
                No account?
                <a href="javascript:void(0)" class="link" onclick="switchTabByName('register')">Become a Member →</a>
            </p>
        </div>

        <!-- Register -->
        <div id="tab-register" class="tab-panel">
            <div class="section-label">Become a Member</div>
            <form method="POST">
                <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
                <div class="field">
                    <label>Full Name</label>
                    <input type="text" name="name" placeholder="Your name" required>
                </div>
                <div class="field">
                    <label>Email</label>
                    <input type="email" name="email" placeholder="you@example.com" required>
                </div>
                <div class="field">
                    <label>Password <span style="color:var(--muted);font-size:10px;">(min 6 chars)</span></label>
                    <input type="password" name="password" placeholder="••••••••" required>
                </div>
                <button type="submit" name="register" class="btn btn-primary">Send Registration Request</button>
            </form>
            <p style="margin-top:14px;font-size:12px;color:var(--muted);text-align:center;line-height:1.6;">
                Your request will be reviewed by admin.<br>You'll be able to login once approved.
            </p>
        </div>

    <?php /* ============ ADMIN VIEW ============ */
    elseif (isAdmin()): ?>

        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap;gap:10px;">
            <div>
                <h3 style="margin:0">Admin Panel</h3>
                <div style="font-size:12px;color:var(--muted);font-family:'Space Mono',monospace;">
                    <?= htmlspecialchars(env('ADMIN_EMAIL','—')) ?>
                </div>
            </div>
            <a href="?logout=1" class="logout-btn">⏻ Logout</a>
        </div>

        <!-- Admin API Key -->
        <div class="section-label">Your Admin API Key</div>
        <?php 
        $adminApiKey = $_SESSION['admin_api_key'] ?? env('ADMIN_APIKEY');
        if ($adminApiKey): 
        ?>
        <div class="apikey-box">
            <div class="apikey-label">X-API-KEY (Admin Access)</div>
            <?= htmlspecialchars($adminApiKey) ?>
        </div>
        <p style="font-size:11px;color:var(--muted);margin-top:8px;font-family:'Space Mono',monospace;">
            Admin can access all data: GET /index.php?api=1 with header <strong style="color:var(--accent)">X-Api-Key: <?= substr($adminApiKey, 0, 10) ?>...</strong>
        </p>
        <?php endif; ?>

        <hr>

        <!-- Add Anime (Admin) -->
        <div class="section-label">Add New Anime (Admin)</div>
        <form method="POST" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
            <div class="field">
                <label>Anime Name</label>
                <input type="text" name="name_admin" placeholder="e.g. Naruto Shippuden" required>
            </div>

            <!-- Upload Method Tabs -->
            <div class="upload-tabs">
                <button type="button" class="upload-tab-btn active" onclick="switchUploadMethod('upload','admin')">📤 Upload</button>
                <button type="button" class="upload-tab-btn" onclick="switchUploadMethod('url','admin')">🔗 URL</button>
            </div>

            <!-- Upload Method -->
            <div id="upload-upload-admin" class="upload-method active">
                <div class="field">
                    <label>Select Image File</label>
                    <input type="file" name="image_file_admin" accept="image/*">
                </div>
            </div>

            <!-- URL Method -->
            <div id="upload-url-admin" class="upload-method">
                <div class="field">
                    <label>Image URL (will be downloaded)</label>
                    <input type="url" name="image_url_admin" placeholder="https://example.com/image.jpg">
                </div>
            </div>

            <button type="submit" name="add_admin" class="btn btn-primary">+ Add Anime</button>
        </form>

        <hr>

        <?php
        $users    = readJSON(USERS_FILE);
        $pending  = array_values(array_filter($users, fn($u) => $u['status'] === 'pending'));
        $approved = array_values(array_filter($users, fn($u) => $u['status'] === 'approved'));
        ?>

        <!-- Pending Requests -->
        <div class="section-label">
            Pending Requests
            <?php if (count($pending) > 0): ?>
                <span class="badge badge-pending"><?= count($pending) ?> NEW</span>
            <?php endif; ?>
        </div>

        <?php if (empty($pending)): ?>
            <div class="no-data">No pending requests 🎉</div>
        <?php else: ?>
            <?php foreach ($pending as $u): ?>
            <div class="user-card">
                <div class="user-card-info">
                    <div class="name"><?= htmlspecialchars($u['name'] ?? 'N/A') ?></div>
                    <div class="email"><?= htmlspecialchars($u['email']) ?></div>
                    <div class="meta">Registered: <?= $u['created_at'] ?? '—' ?></div>
                </div>
                <div class="actions">
                    <span class="badge badge-pending">PENDING</span>
                    <a href="?approve=<?= urlencode($u['email']) ?>" class="btn btn-approve">✓ Approve</a>
                    <a href="?reject=<?= urlencode($u['email']) ?>"
                       class="btn btn-danger"
                       onclick="return confirm('Reject and delete <?= htmlspecialchars($u['email']) ?>?')">✕ Reject</a>
                </div>
            </div>
            <?php endforeach; ?>
        <?php endif; ?>

        <hr>

        <!-- Approved Members -->
        <div class="section-label">Approved Members (<?= count($approved) ?>)</div>

        <?php if (empty($approved)): ?>
            <div class="no-data">No approved members yet</div>
        <?php else: ?>
            <?php foreach ($approved as $u): ?>
            <div class="user-card">
                <div class="user-card-info">
                    <div class="name"><?= htmlspecialchars($u['name'] ?? 'N/A') ?></div>
                    <div class="email"><?= htmlspecialchars($u['email']) ?></div>
                    <div class="meta">Approved: <?= $u['approved_at'] ?? '—' ?></div>
                </div>
                <div class="actions">
                    <span class="badge badge-approved">APPROVED</span>
                    <a href="?reject=<?= urlencode($u['email']) ?>"
                       class="btn btn-danger"
                       onclick="return confirm('Remove member <?= htmlspecialchars($u['email']) ?>?')">✕ Remove</a>
                </div>
            </div>
            <?php endforeach; ?>
        <?php endif; ?>

    <?php /* ============ USER VIEW ============ */
    elseif (isLoggedIn()): ?>

        <div class="welcome-bar">
            <div>
                <div class="greet">👋 Welcome, <?= htmlspecialchars($_SESSION['user_name'] ?? 'Member') ?>!</div>
                <div class="email"><?= htmlspecialchars($_SESSION['user']) ?></div>
            </div>
            <a href="?logout=1" class="logout-btn">⏻ Logout</a>
        </div>

        <!-- API Key -->
        <div class="section-label">Your API Key</div>
        <?php if (!empty($_SESSION['api_key'])): ?>
        <div class="apikey-box">
            <div class="apikey-label">X-API-KEY</div>
            <?= htmlspecialchars($_SESSION['api_key']) ?>
        </div>
        <p style="font-size:11px;color:var(--muted);margin-top:8px;font-family:'Space Mono',monospace;">
            Use: GET /index.php?api=1 with header <strong style="color:var(--accent)">X-Api-Key: YOUR_KEY</strong>
        </p>
        <?php endif; ?>

        <hr>

        <!-- Add Anime -->
        <div class="section-label">Add New Anime</div>
        <form method="POST" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
            <div class="field">
                <label>Anime Name</label>
                <input type="text" name="name" placeholder="e.g. Naruto Shippuden" required>
            </div>

            <!-- Upload Method Tabs -->
            <div class="upload-tabs">
                <button type="button" class="upload-tab-btn active" onclick="switchUploadMethod('upload','user')">📤 Upload</button>
                <button type="button" class="upload-tab-btn" onclick="switchUploadMethod('url','user')">🔗 URL</button>
            </div>

            <!-- Upload Method -->
            <div id="upload-upload-user" class="upload-method active">
                <div class="field">
                    <label>Select Image File</label>
                    <input type="file" name="image_file" accept="image/*">
                </div>
            </div>

            <!-- URL Method -->
            <div id="upload-url-user" class="upload-method">
                <div class="field">
                    <label>Image URL (will be downloaded)</label>
                    <input type="url" name="image_url" placeholder="https://example.com/image.jpg">
                </div>
            </div>

            <button type="submit" name="add" class="btn btn-primary">+ Add Anime</button>
        </form>

        <hr>
        <div style="text-align:center;">
            <a href="?api=1&key=<?= urlencode($_SESSION['api_key'] ?? '') ?>" class="link" target="_blank">📡 View API JSON →</a>
        </div>

    <?php endif; ?>
</div>

<script>
function switchTab(name, el) {
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.getElementById('tab-' + name).classList.add('active');
    el.classList.add('active');
}

function switchTabByName(name) {
    const tabs = document.querySelectorAll('.tab');
    const panels = document.querySelectorAll('.tab-panel');
    panels.forEach(p => p.classList.remove('active'));
    tabs.forEach(t => t.classList.remove('active'));
    document.getElementById('tab-' + name).classList.add('active');
    tabs.forEach(t => {
        if (t.getAttribute('onclick') && t.getAttribute('onclick').includes("'" + name + "'")) {
            t.classList.add('active');
        }
    });
}

function switchUploadMethod(method, userType) {
    const prefix = 'upload-' + method + '-' + userType;
    document.querySelectorAll('[id^="upload-"][id$="-' + userType + '"]').forEach(el => {
        el.classList.remove('active');
    });
    document.getElementById(prefix).classList.add('active');
    
    // Update button states
    document.querySelectorAll('.upload-tab-btn').forEach(btn => {
        btn.classList.remove('active');
    });
    event.target.classList.add('active');
}

// Auto-open register tab if register error/message shown
<?php
$openTab = '';
if (isset($_POST['register'])) $openTab = 'register';
elseif (isset($_POST['login']))  $openTab = 'login';
elseif (isset($_POST['admin_login'])) $openTab = 'admin';
if ($openTab && (!isLoggedIn() && !isAdmin())):
?>
document.addEventListener('DOMContentLoaded', () => {
    const target = '<?= $openTab ?>';
    switchTabByName(target);
});
<?php endif; ?>
</script>
</body>
</html>
