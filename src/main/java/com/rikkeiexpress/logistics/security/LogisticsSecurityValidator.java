package com.rikkeiexpress.logistics.security;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 3-Layer Defense Security Validator for RikkeiExpress Logistics System.
 * - Layer 1: SQL Injection Protection & Query Sanitization.
 * - Layer 2: Path Traversal Defense.
 * - Layer 3: PII Data Masking & Validation (invoked in LogIncidentDTO).
 */
public class LogisticsSecurityValidator {

    // Regex matching dangerous SQL keywords and multi-statement separators
    private static final Pattern FORBIDDEN_SQL_PATTERN = Pattern.compile(
            "(?i)\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC|EXECUTE|CREATE)\\b|;|--|/\\*|\\*/"
    );

    // Regex matching SELECT statement prefix
    private static final Pattern SELECT_PREFIX_PATTERN = Pattern.compile("^(?i)\\s*SELECT\\b");

    // Regex matching LIMIT clause
    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)\\b");

    private static final int MAX_ALLOWED_LIMIT = 100;

    /**
     * Layer 1: Validates and sanitizes SQL queries.
     * - Must start with SELECT.
     * - Blocks dangerous SQL keywords and characters (DROP, DELETE, UPDATE, ;, --, etc.).
     * - Enforces LIMIT <= 100 (appends LIMIT 100 if missing, clamps to 100 if N > 100).
     *
     * @param rawSql Raw SQL query string from user/agent
     * @return Sanitized SQL query string
     * @throws SecurityException if SQL fails security checks
     */
    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.isBlank()) {
            throw new SecurityException("SQL Security Error: SQL query cannot be null or empty");
        }

        String trimmedSql = rawSql.trim();

        // 1. Enforce SELECT queries only
        if (!SELECT_PREFIX_PATTERN.matcher(trimmedSql).find()) {
            throw new SecurityException("SQL Security Error: Only SELECT queries are permitted.");
        }

        // 2. Block dangerous keywords and characters
        Matcher forbiddenMatcher = FORBIDDEN_SQL_PATTERN.matcher(trimmedSql);
        if (forbiddenMatcher.find()) {
            throw new SecurityException("SQL Security Error: Dangerous SQL keyword or character detected: '" 
                    + forbiddenMatcher.group() + "'");
        }

        // 3. Process and sanitize LIMIT clause
        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmedSql);
        if (limitMatcher.find()) {
            int currentLimit = Integer.parseInt(limitMatcher.group(1));
            if (currentLimit > MAX_ALLOWED_LIMIT) {
                // Replace Limit > 100 with LIMIT 100
                return limitMatcher.replaceFirst("LIMIT " + MAX_ALLOWED_LIMIT);
            }
            return trimmedSql;
        } else {
            // Append LIMIT 100 if missing
            return trimmedSql + " LIMIT " + MAX_ALLOWED_LIMIT;
        }
    }

    /**
     * Layer 2: Sanitizes report file paths to prevent Path Traversal attacks.
     * Uses Path.normalize() and checks if resolved path stays inside restricted base directory.
     *
     * @param baseDir Base directory path restriction (e.g., "C:/data/logistics/reports")
     * @param userFileName User-supplied relative file path/name
     * @return Normalized Path object guaranteed to be within base directory
     * @throws SecurityException if Path Traversal attempt is detected
     */
    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || baseDir.isBlank() || userFileName == null || userFileName.isBlank()) {
            throw new SecurityException("Path Security Error: Base directory and filename must not be empty.");
        }

        Path basePath = Paths.get(baseDir).toAbsolutePath().normalize();
        Path resolvedPath = basePath.resolve(userFileName).normalize();

        // Strict Path Traversal Check: Resolved path MUST start with base directory path
        if (!resolvedPath.startsWith(basePath)) {
            throw new SecurityException("Path Security Error: Path Traversal attack detected! Access denied for path: " + userFileName);
        }

        return resolvedPath;
    }
}
