<?php
require "config.php";
$error = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $first_name = trim($_POST["first_name"] ?? '');
    $last_name  = trim($_POST["last_name"] ?? '');
    $username   = trim($_POST["username"] ?? '');
    $email      = trim($_POST["email"] ?? '');
    $password   = $_POST["password"] ?? '';

    // Validate all required fields
    if ($first_name === "" || $last_name === "" || $username === "" || $email === "" || $password === "") {
        $error = "All fields are required.";
    }
    elseif (!preg_match("/^[a-zA-Z\s]+$/", $first_name)) {
        $error = "First name can only contain letters and spaces.";
    } 
    elseif (!preg_match("/^[a-zA-Z\s]+$/", $last_name)) {
        $error = "Last name can only contain letters and spaces.";
    }
    elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = "Invalid email address.";
    }
    elseif (strlen($password) < 8) {
        $error = "Password must be at least 8 characters.";
    } else {
        // Check for duplicate username
        $stmt = $conn->prepare("SELECT id FROM accounts WHERE username = ?");
        $stmt->bind_param("s", $username);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows > 0) {
            $error = "Username already exists.";
        } else {
            // Check for duplicate email
            $stmt = $conn->prepare("SELECT id FROM accounts WHERE email = ?");
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $stmt->store_result();

            if ($stmt->num_rows > 0) {
                $error = "Email already exists.";
            } else {
                $hash = password_hash($password, PASSWORD_DEFAULT);
                $stmt = $conn->prepare(
                    "INSERT INTO accounts (first_name, last_name, username, email, password)
                     VALUES (?, ?, ?, ?, ?)"
                );
                $stmt->bind_param(
                    "sssss",
                    $first_name,
                    $last_name,
                    $username,
                    $email,
                    $hash
                );
                $stmt->execute();
                header("Location: index.php");
                exit;
            }
            $stmt->close();
        }
        $stmt->close();
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Register</title>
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

    .form-card {
        background: #fff;
        padding: 40px 30px;
        border-radius: 12px;
        box-shadow: 0 10px 25px rgba(0,0,0,0.2);
        width: 100%;
        max-width: 450px;
    }

    h2 {
        margin-top: 0;
        margin-bottom: 20px;
        color: #333;
        text-align: center;
    }

    input[type=text], input[type=password], input[type=email] {
        width: 100%;
        padding: 12px;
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

    .error { color: #ff4d4d; margin: 5px 0; text-align:center; }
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

<div class="form-card">
    <h2>Register</h2>

    <?php if ($error): ?>
        <p class="error"><?= htmlspecialchars($error) ?></p>
    <?php endif; ?>

    <form method="post">
        First Name:<br>
        <input type="text" name="first_name" value="<?= htmlspecialchars($_POST['first_name'] ?? '') ?>">

        Last Name:<br>
        <input type="text" name="last_name" value="<?= htmlspecialchars($_POST['last_name'] ?? '') ?>">

        Username:<br>
        <input type="text" name="username" value="<?= htmlspecialchars($_POST['username'] ?? '') ?>">

        Email:<br>
        <input type="email" name="email" value="<?= htmlspecialchars($_POST['email'] ?? '') ?>">

        Password:<br>
        <input type="password" name="password"><br>

        <button type="submit">Create Account</button>
    </form>

    <div style="text-align:center;">
        <a href="index.php" class="button-link">Return</a>
    </div>
</div>

</body>
</html>
