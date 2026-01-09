<?php
require 'config.php';

if (!isset($_SESSION["user_id"])) {
    header("Location: login.php");
    exit;
}

$errors = [];
$success = "";

/* Fetch current user data */
$stmt = mysqli_prepare(
    $conn,
    "SELECT first_name, last_name, username, email, password FROM accounts WHERE id = ?"
);
mysqli_stmt_bind_param($stmt, "i", $_SESSION["user_id"]);
mysqli_stmt_execute($stmt);
mysqli_stmt_bind_result($stmt, $first_name, $last_name, $username, $email, $current_password_hash);
mysqli_stmt_fetch($stmt);
mysqli_stmt_close($stmt);

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    if (isset($_POST['update_info'])) {
        $new_first_name = trim($_POST["first_name"] ?? '');
        $new_last_name  = trim($_POST["last_name"] ?? '');
        $new_username   = trim($_POST["username"] ?? '');
        $new_email      = trim($_POST["email"] ?? '');
        $current_password = $_POST["current_password_info"] ?? '';

        // Validation
        if ($new_first_name === '' || $new_last_name === '' || $new_username === '' || $new_email === '') {
            $errors[] = "All fields are required.";
        }
        if (!preg_match("/^[a-zA-Z\s]+$/", $new_first_name)) {
            $errors[] = "First name can only contain letters and spaces.";
        }
        if (!preg_match("/^[a-zA-Z\s]+$/", $new_last_name)) {
            $errors[] = "Last name can only contain letters and spaces.";
        }
        if (!filter_var($new_email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = "Invalid email address.";
        }
        if (!password_verify($current_password, $current_password_hash)) {
            $errors[] = "Current password is incorrect.";
        }

        // Check duplicates
        $stmt = mysqli_prepare($conn, "SELECT id FROM accounts WHERE username = ? AND id != ?");
        mysqli_stmt_bind_param($stmt, "si", $new_username, $_SESSION["user_id"]);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        if (mysqli_stmt_num_rows($stmt) > 0) $errors[] = "Username is already taken.";
        mysqli_stmt_close($stmt);

        $stmt = mysqli_prepare($conn, "SELECT id FROM accounts WHERE email = ? AND id != ?");
        mysqli_stmt_bind_param($stmt, "si", $new_email, $_SESSION["user_id"]);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        if (mysqli_stmt_num_rows($stmt) > 0) $errors[] = "Email is already used by another account.";
        mysqli_stmt_close($stmt);

        // Update info
        if (!$errors) {
            $stmt = mysqli_prepare($conn, "UPDATE accounts SET first_name=?, last_name=?, username=?, email=? WHERE id=?");
            mysqli_stmt_bind_param($stmt, "ssssi", $new_first_name, $new_last_name, $new_username, $new_email, $_SESSION["user_id"]);
            mysqli_stmt_execute($stmt);
            mysqli_stmt_close($stmt);

            $success = "Account information updated successfully.";
            $first_name = $new_first_name;
            $last_name = $new_last_name;
            $username = $new_username;
            $email = $new_email;
        }

    } elseif (isset($_POST['change_password'])) {
        $current_password = $_POST["current_password_pass"] ?? '';
        $new_password     = $_POST["new_password"] ?? '';
        $confirm_password = $_POST["confirm_password"] ?? '';

        if (!password_verify($current_password, $current_password_hash)) {
            $errors[] = "Current password is incorrect.";
        }
        if (strlen($new_password) < 8) $errors[] = "New password must be at least 8 characters.";
        if ($new_password !== $confirm_password) $errors[] = "New password and confirm password do not match.";

        if (!$errors) {
            $hash = password_hash($new_password, PASSWORD_DEFAULT);
            $stmt = mysqli_prepare($conn, "UPDATE accounts SET password=? WHERE id=?");
            mysqli_stmt_bind_param($stmt, "si", $hash, $_SESSION["user_id"]);
            mysqli_stmt_execute($stmt);
            mysqli_stmt_close($stmt);
            $success = "Password changed successfully.";
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Edit Account</title>
<style>
    body {
        margin: 0;
        padding: 0;
        background: linear-gradient(135deg, #6a11cb 0%, #2575fc 100%);
        font-family: Arial, sans-serif;
        display: flex;
        justify-content: center;
        align-items: flex-start;
        min-height: 100vh;
        padding-top: 50px;
    }

    .container {
        background: #fff;
        padding: 40px 30px;
        border-radius: 12px;
        box-shadow: 0 10px 25px rgba(0,0,0,0.2);
        width: 100%;
        max-width: 500px;
    }

    h2 {
        margin-top: 0;
        margin-bottom: 20px;
        color: #333;
        text-align: center;
    }

    p {
        font-size: 16px;
        margin: 5px 0;
    }

    .error { color: #ff4d4d; margin: 5px 0; }
    .success { color: green; margin: 5px 0; }

    input[type=text], input[type=password], input[type=email] {
        width: 100%;
        padding: 10px;
        margin: 6px 0 12px 0;
        border-radius: 6px;
        border: 1px solid #ccc;
        font-size: 14px;
    }

    button {
        background-color: #2575fc;
        color: white;
        padding: 12px;
        margin-top: 10px;
        border: none;
        border-radius: 8px;
        font-size: 16px;
        cursor: pointer;
        width: 100%;
        transition: 0.3s;
    }

    button:hover {
        background-color: #1a5edb;
    }

    hr {
        margin: 25px 0;
        border: 0;
        border-top: 1px solid #eee;
    }

    a.button-link {
        display: inline-block;
        text-decoration: none;
        background-color: #6c757d;
        color: #fff;
        padding: 10px 15px;
        border-radius: 6px;
        font-size: 14px;
        margin-top: 15px;
        transition: 0.3s;
    }

    a.button-link:hover {
        background-color: #5a6268;
    }
</style>
</head>
<body>

<div class="container">
    <h2>Edit Account Information</h2>

    <?php if ($success): ?><p class="success"><?= e($success) ?></p><?php endif; ?>
    <?php foreach ($errors as $error): ?><p class="error"><?= e($error) ?></p><?php endforeach; ?>

    <form method="post">
        <input type="hidden" name="update_info" value="1">

        First Name:<br>
        <input type="text" name="first_name" value="<?= e($first_name) ?>">

        Last Name:<br>
        <input type="text" name="last_name" value="<?= e($last_name) ?>">

        Username:<br>
        <input type="text" name="username" value="<?= e($username) ?>">

        Email:<br>
        <input type="email" name="email" value="<?= e($email) ?>">

        Current Password (required to save changes):<br>
        <input type="password" name="current_password_info" required>

        <button type="submit">Update Info</button>
    </form>

    <hr>

    <h2>Change Password</h2>

    <form method="post">
        <input type="hidden" name="change_password" value="1">

        Current Password:<br>
        <input type="password" name="current_password_pass" required>

        New Password:<br>
        <input type="password" name="new_password" required>

        Confirm New Password:<br>
        <input type="password" name="confirm_password" required>

        <button type="submit">Change Password</button>
    </form>

    <a href="dashboard.php" class="button-link">Return to Dashboard</a>
</div>

</body>
</html>
        