package com.rikkeiexpress.logistics.security;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java Record representing a structured logistics incident log item.
 * Includes tracking code format validation and PII data masking (Layer 3 defense).
 */
public record LogIncidentDTO(
        String timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage
) {
    // Regex for valid tracking code format: RK-YYYY-XXX (e.g. RK-2026-001)
    private static final Pattern TRACKING_CODE_PATTERN = Pattern.compile("^RK-\\d{4}-\\d{3}$");

    // Regex for matching raw log lines
    private static final Pattern LOG_LINE_PATTERN = Pattern.compile(
            "\\[(?<timestamp>[^\\]]+)\\]\\s+ERROR\\s+\\[(?<service>[^\\]]+)\\]\\s+-\\s+(?<error>[^!]+!)\\s+Tracking:\\s*(?<tracking>RK-\\d{4}-\\d{3}),\\s*Hub:\\s*(?<hub>[^,]+),(?:[^,]+,)*\\s*Customer:\\s*(?<customer>.+)"
    );

    /**
     * Compact constructor: Validates tracking code format.
     */
    public LogIncidentDTO {
        if (trackingCode != null && !TRACKING_CODE_PATTERN.matcher(trackingCode).matches()) {
            throw new IllegalArgumentException("Invalid Tracking Code format: '" + trackingCode 
                    + "'. Expected format: RK-YYYY-XXX (e.g. RK-2026-001)");
        }
    }

    /**
     * Layer 3: PII Data Masking helper.
     * - Masks 4 middle digits of phone number (e.g., 0912345678 -> 091****678).
     * - Masks customer name (e.g., "Nguyen Van An" -> "N*** A***").
     *
     * @param rawCustomerInfo Raw customer string, e.g. "Nguyen Van An (0912345678)" or "Nguyen Van An (Phone: 0912345678)"
     * @return Masked customer string, e.g. "N*** A*** (091****678)"
     */
    public static String maskCustomerInfo(String rawCustomerInfo) {
        if (rawCustomerInfo == null || rawCustomerInfo.isBlank()) {
            return rawCustomerInfo;
        }

        // 1. Mask 10-digit phone number (e.g. 0912345678 -> 091****678)
        Pattern phonePattern = Pattern.compile("\\b(\\d{3})\\d{4}(\\d{3})\\b");
        Matcher phoneMatcher = phonePattern.matcher(rawCustomerInfo);
        String maskedPhoneStr = phoneMatcher.replaceAll("$1****$2");

        // Clean up "(Phone: " prefix if present to normalize formatting
        maskedPhoneStr = maskedPhoneStr.replaceAll("(?i)\\(Phone:\\s*", "(");

        // 2. Extract name part before '('
        int parenIndex = maskedPhoneStr.indexOf('(');
        String namePart = (parenIndex != -1) ? maskedPhoneStr.substring(0, parenIndex).trim() : maskedPhoneStr.trim();
        String phonePart = (parenIndex != -1) ? maskedPhoneStr.substring(parenIndex).trim() : "";

        // Mask name words: "Nguyen Van An" -> "N*** A***"
        String[] words = namePart.split("\\s+");
        String maskedName;
        if (words.length == 0 || words[0].isBlank()) {
            maskedName = namePart;
        } else if (words.length == 1) {
            maskedName = words[0].charAt(0) + "***";
        } else {
            // Keep initial of first name and last name
            maskedName = words[0].charAt(0) + "*** " + words[words.length - 1].charAt(0) + "***";
        }

        if (!phonePart.isEmpty()) {
            return maskedName + " " + phonePart;
        }
        return maskedName;
    }

    /**
     * Parses an unstructured raw log line into a structured LogIncidentDTO record with PII masking applied.
     *
     * @param logLine Raw log string
     * @return Parsed LogIncidentDTO record
     */
    public static LogIncidentDTO parseLogLine(String logLine) {
        if (logLine == null || logLine.isBlank()) {
            throw new IllegalArgumentException("Log line cannot be null or empty");
        }

        Matcher matcher = LOG_LINE_PATTERN.matcher(logLine.trim());
        if (!matcher.find()) {
            throw new IllegalArgumentException("Unrecognized log line format: " + logLine);
        }

        String timestamp = matcher.group("timestamp");
        String serviceName = matcher.group("service");
        String errorMessage = matcher.group("error");
        String trackingCode = matcher.group("tracking");
        String hubCode = matcher.group("hub");
        String rawCustomer = matcher.group("customer");

        String maskedCustomer = maskCustomerInfo(rawCustomer);

        return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }
}
