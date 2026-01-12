/*
 * 8. Error Handling & Logging
 */

package edu.nu.owaspapivulnlab.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

import java.util.HashMap;
import java.util.Map;

@ControllerAdvice
public class GlobalErrorHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalErrorHandler.class);

    // Use environment property to switch between production/dev behavior
    @Value("${app.env:dev}")
    private String appEnv;

    // Catch all unexpected exceptions
    @ExceptionHandler(Exception.class)
    public ResponseEntity<?> all(Exception e) {
        // Log full stack trace on the server (safe logging)
        log.error("Unhandled exception occurred", e);

        Map<String, String> errorMap = new HashMap<>();
        if ("prod".equalsIgnoreCase(appEnv)) {
            // Generic message for production
            errorMap.put("error", "Internal server error");
            errorMap.put("message", "Something went wrong. Please contact support.");
        } else {
            // Verbose message only in development
            errorMap.put("error", e.getClass().getSimpleName());
            errorMap.put("message", e.getMessage());
        }

        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorMap);
    }

    // Database-specific exception handling
    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<?> db(DataAccessException e) {
        log.error("Database error", e);

        Map<String, String> errorMap = new HashMap<>();
        if ("prod".equalsIgnoreCase(appEnv)) {
            errorMap.put("error", "Database access error");
            errorMap.put("message", "A data operation failed. Please try again later.");
        } else {
            errorMap.put("error", "DatabaseError");
            errorMap.put("message", e.getMessage());
        }

        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorMap);
    }
}
