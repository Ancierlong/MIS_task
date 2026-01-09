<?php
session_start();

$conn = new mysqli("localhost", "root", "", "site");

if ($conn->connect_error) {
    die("Database connection failed");
}

function e($string) {
    return htmlspecialchars($string ?? '', ENT_QUOTES, 'UTF-8');
}

