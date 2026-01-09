<?php
require "config.php";

if (!isset($_SESSION["user_id"])) {
    header("Location: login.php");
    exit;
}

$userId = $_SESSION["user_id"];

$stmt = $conn->prepare(
    "SELECT username, email, first_name, last_name, date_created FROM accounts WHERE id = ?"
);
$stmt->bind_param("i", $userId);
$stmt->execute();
$stmt->bind_result($username, $email, $first_name, $last_name, $date_created);

if (!$stmt->fetch()) {
    session_destroy();
    header("Location: login.php");
    exit;
}
$stmt->close();
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Dashboard</title>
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
        text-align: left;
    }

    h2 {
        margin-top: 0;
        margin-bottom: 25px;
        color: #333;
        text-align: center;
    }

    p {
        font-size: 16px;
        margin: 8px 0;
        color: #555;
    }

    b {
        color: #333;
    }

    hr {
        margin: 25px 0;
        border: 0;
        border-top: 1px solid #eee;
    }

    a.button {
        display: inline-block;
        text-decoration: none;
        background-color: #2575fc;
        color: #fff;
        padding: 12px 20px;
        margin: 8px 5px 0 0;
        border-radius: 8px;
        font-size: 16px;
        transition: 0.3s;
    }

    a.button:hover {
        background-color: #1a5edb;
    }
</style>
</head>
<body>

<div class="container">
    <h2>Dashboard</h2>

    <p><b>Username:</b> <?= htmlspecialchars($username) ?></p>
    <p><b>Email:</b> <?= htmlspecialchars($email) ?></p>
    <p><b>First Name:</b> <?= htmlspecialchars($first_name) ?></p>
    <p><b>Last Name:</b> <?= htmlspecialchars($last_name) ?></p>
    <p><b>Date Created:</b> <?= htmlspecialchars($date_created) ?></p>

    <hr>

    <a href="account.php" class="button">Edit Account</a>
    <a href="logout.php" class="button">Logout</a>
</div>

</body>
</html>
