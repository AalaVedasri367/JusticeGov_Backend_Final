package com.justicegov.demo.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.justicegov.demo.config.JwtUtil;
import com.justicegov.demo.dto.AuthRequest;
import com.justicegov.demo.dto.AuthResponse;
import com.justicegov.demo.dto.ForgotPasswordReq;
import com.justicegov.demo.dto.ResetPasswordReq;
import com.justicegov.demo.dto.UserRegistrationReq;
import com.justicegov.demo.dto.UserResponse;
import com.justicegov.demo.model.AuditLog;
import com.justicegov.demo.service.IdentityService;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
@Slf4j
public class IdentityController {

    private final IdentityService identityService;
    private final JwtUtil jwtUtil;

    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@RequestBody UserRegistrationReq request) {
        return ResponseEntity.ok(identityService.registerUser(request));
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody AuthRequest req) {
        AuthResponse response = identityService.authenticate(req);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/logs")
    public ResponseEntity<List<AuditLog>> getLogs(@RequestHeader("admin-id") Long adminId) {
        return ResponseEntity.ok(identityService.getAllLogs(adminId));
    }

    @PutMapping("/approve/{email}")
    public ResponseEntity<String> approveUser(@PathVariable String email) {
        log.info("Received request to approve user: {}", email);
        return ResponseEntity.ok(identityService.approveUser(email));
    }

    @PutMapping("/suspend/{email}")
    public ResponseEntity<String> suspendUser(@PathVariable String email) {
        return ResponseEntity.ok(identityService.suspendUser(email));
    }

    @PutMapping("/reactivate/{email}")
    public ResponseEntity<String> reactivateUser(@PathVariable String email) {
        return ResponseEntity.ok(identityService.reactivateUser(email));
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<String> forgotPassword(@RequestBody ForgotPasswordReq req) {
        return ResponseEntity.ok(identityService.forgotPassword(req.getEmail()));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<String> resetPassword(@RequestBody ResetPasswordReq req) {
        return ResponseEntity.ok(identityService.resetPassword(req));
    }

    @GetMapping("/validate")
    public ResponseEntity<?> validateToken(@RequestHeader("Authorization") String token) {
        log.info("Token validation requested by downstream service.");
        if (token != null && token.startsWith("Bearer ")) {
            token = token.substring(7);
        }
        try {
            jwtUtil.validateToken(token);
            String email = jwtUtil.extractUsername(token);
            String role = jwtUtil.extractRole(token); 
            return ResponseEntity.ok(new AuthResponse(token, email, role, "ACTIVE", "Token is valid"));
        } catch (Exception e) {
            log.error("Invalid or expired token rejected during validation check.");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or expired token");
        }
    }

    @GetMapping("/users/{userId}")
    public ResponseEntity<UserResponse> getUserById(@PathVariable Long userId) {
        log.info("Fetching user details for userId={}", userId);
        return ResponseEntity.ok(identityService.getUserById(userId));
    }
}