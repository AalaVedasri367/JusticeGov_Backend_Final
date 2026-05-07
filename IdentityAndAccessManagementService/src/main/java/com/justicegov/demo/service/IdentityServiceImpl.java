package com.justicegov.demo.service;

import java.time.LocalDateTime;
import java.util.List;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.justicegov.demo.config.JwtUtil;
import com.justicegov.demo.dto.AuthRequest;
import com.justicegov.demo.dto.AuthResponse;
import com.justicegov.demo.dto.ResetPasswordReq;
import com.justicegov.demo.dto.UserRegistrationReq;
import com.justicegov.demo.dto.UserResponse;
import com.justicegov.demo.model.AuditLog;
import com.justicegov.demo.model.PasswordResetToken;
import com.justicegov.demo.model.User;
import com.justicegov.demo.model.UserRole;
import com.justicegov.demo.model.UserStatus;
import com.justicegov.demo.repository.AuditLogRepository;
import com.justicegov.demo.repository.PasswordResetTokenRepository;
import com.justicegov.demo.repository.UserRepository;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Service
@RequiredArgsConstructor
@Slf4j
public class IdentityServiceImpl implements IdentityService {

	private final UserRepository userRepository;
	private final AuditLogRepository auditLogRepository; 
	private final PasswordEncoder passwordEncoder;
	private final AuthenticationManager authenticationManager;
	private final JwtUtil jwtUtil;
	private final PasswordResetTokenRepository tokenRepo;

	@Override
	@Transactional
	public UserResponse registerUser(UserRegistrationReq req) {
		log.info("Attempting to register new user with email: {}", req.getEmail());
		User user = new User();
		user.setName(req.getName());
		user.setEmail(req.getEmail());
		user.setPhone(req.getPhone());
		user.setPassword(passwordEncoder.encode(req.getPassword()));
		user.setRole(req.getRole());
		user.setStatus(UserStatus.PENDING); 
		
		User savedUser = userRepository.save(user);
		
		AuditLog logEntry = new AuditLog();
		logEntry.setUserId(savedUser.getUserId());
		logEntry.setAction("REGISTER_USER");
		logEntry.setResource("IDENTITY");
		logEntry.setTimestamp(LocalDateTime.now());
		auditLogRepository.save(logEntry);
		
		log.info("Successfully registered user: {}. Status is PENDING.", savedUser.getEmail());
		return mapToResponse(savedUser);
	}

	@Override
	public AuthResponse authenticate(AuthRequest req) {
		log.info("Authentication requested for email: {}", req.getEmail());
		authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(req.getEmail(), req.getPassword()));
		
		User user = userRepository.findByEmail(req.getEmail()).orElseThrow(() -> {
			log.error("Authentication failed: User {} not found in database", req.getEmail());
			return new RuntimeException("User not found");
		});

		if (user.getStatus().name().equals("INACTIVE")) {
			log.warn("Blocked login attempt from suspended account: {}", req.getEmail());
			throw new RuntimeException("Access Denied: Your account has been deactivated by an Administrator.");
		}
		
		if (user.getStatus().name().equals("PENDING")) {
			log.warn("Blocked login attempt from unapproved pending account: {}", req.getEmail());
			throw new RuntimeException("Access Denied: Your account is pending administrator approval.");
		}

		logAction(user, "LOGIN_SUCCESS", "IDENTITY");
		String token = jwtUtil.generateToken(user.getEmail(), user.getRole().name());
		
		log.info("Authentication successful for: {}", req.getEmail());
		return new AuthResponse(token, user.getEmail(), user.getRole().name(), user.getStatus().name(),
				"Login Successful");
	}

	@Override
	@Transactional
	public void logAction(User user, String action, String resource) {
		log.debug("Recording audit log for user: {}, action: {}", user.getEmail(), action);
		AuditLog logEntry = new AuditLog();
		logEntry.setUserId(user.getUserId());
		logEntry.setAction(action);
		logEntry.setResource(resource);
		logEntry.setTimestamp(LocalDateTime.now());
		auditLogRepository.save(logEntry);
	}

	@Override
	public List<AuditLog> getAllLogs(Long adminId) {
		log.info("Audit logs requested by User ID: {}", adminId);
		User admin = userRepository.findById(adminId).orElseThrow(() -> new RuntimeException("User not found"));
		
		if (admin.getRole() != UserRole.ADMIN) {
			log.warn("Unauthorized log access attempt blocked for User ID: {}", adminId);
			throw new RuntimeException("Access Denied: Admin role required");
		}
		
		log.info("Successfully fetched all audit logs for Admin ID: {}", adminId);
		return auditLogRepository.findAll();
	}

	@Override
	public String approveUser(String email) {
		log.info("Attempting to approve pending user account: {}", email);
		User user = userRepository.findByEmail(email)
				.orElseThrow(() -> new RuntimeException("User not found with email: " + email));
				
		if (!user.getStatus().name().equals("PENDING")) {
			log.info("Approval skipped. User {} is not in a PENDING state.", email);
			return "User " + email + " is not pending approval.";
		}
		
		user.setStatus(UserStatus.ACTIVE);
		userRepository.save(user);
		
		logAction(user, "ACCOUNT_APPROVED", "IDENTITY");
		log.info("Successfully approved user account: {}", email);
		return "User " + email + " has been successfully approved and can now log in.";
	}

	@Override
	public String suspendUser(String email) {
		log.info("Attempting to suspend user account: {}", email);
		User user = userRepository.findByEmail(email)
				.orElseThrow(() -> new RuntimeException("User not found with email: " + email));
				
		user.setStatus(UserStatus.INACTIVE);
		userRepository.save(user);
		
		logAction(user, "ACCOUNT_SUSPENDED", "IDENTITY");
		log.info("Successfully suspended user account: {}", email);
		return "User " + email + " has been successfully suspended.";
	}

	@Override
	public String reactivateUser(String email) {
		log.info("Attempting to reactivate user account: {}", email);
		User user = userRepository.findByEmail(email)
				.orElseThrow(() -> new RuntimeException("User not found with email: " + email));
				
		if (user.getStatus().name().equals("ACTIVE")) {
			log.info("Reactivation skipped. User {} is already ACTIVE.", email);
			return "User " + email + " is already active.";
		}
		
		user.setStatus(UserStatus.ACTIVE);
		userRepository.save(user);
		
		logAction(user, "ACCOUNT_REACTIVATED", "IDENTITY");
		log.info("Successfully reactivated user account: {}", email);
		return "User " + email + " has been successfully reactivated. They can now log in.";
	}

	@Override
	@Transactional
	public String forgotPassword(String email) {
		log.info("Forgot password requested for email: {}", email);
		User user = userRepository.findByEmail(email)
				.orElseThrow(() -> new RuntimeException("If this email exists, a reset link will be sent."));
				
		String token = java.util.UUID.randomUUID().toString();
		PasswordResetToken resetToken = new PasswordResetToken();
		resetToken.setToken(token);
		resetToken.setUserId(user.getUserId());
		resetToken.setExpiryDate(LocalDateTime.now().plusMinutes(15));
		tokenRepo.save(resetToken);
		
		log.info("MOCK EMAIL SENDER: Email sent to {} with reset token: {}", email, token);
		return "If an account matches that email, a password reset token has been sent.";
	}

	@Override
	@Transactional
	public String resetPassword(ResetPasswordReq req) {
		log.info("Attempting to reset password with provided token.");
		PasswordResetToken resetToken = tokenRepo.findByToken(req.getResetToken())
				.orElseThrow(() -> new RuntimeException("Invalid or missing token."));
				
		if (resetToken.getExpiryDate().isBefore(LocalDateTime.now())) {
			tokenRepo.delete(resetToken);
			throw new RuntimeException("Token has expired. Please request a new one.");
		}
		
		User user = userRepository.findById(resetToken.getUserId())
				.orElseThrow(() -> new RuntimeException("User associated with token not found."));
				
		user.setPassword(passwordEncoder.encode(req.getNewPassword()));
		userRepository.save(user);
		tokenRepo.delete(resetToken);
		
		logAction(user, "PASSWORD_RESET_SUCCESS", "IDENTITY");
		log.info("Password successfully reset for user: {}", user.getEmail());
		return "Your password has been successfully reset. You may now log in.";
	}

	@Override
	public UserResponse getUserById(Long userId) {
		User user = userRepository.findById(userId).orElseThrow(() -> new RuntimeException("User not found"));
 
		return new UserResponse(user.getUserId(), user.getName(), user.getEmail(), user.getRole().name(),
				user.getStatus().name());
	}

	private UserResponse mapToResponse(User user) {
		UserResponse res = new UserResponse();
		res.setUserId(user.getUserId());
		res.setName(user.getName());
		res.setEmail(user.getEmail());
		res.setRole(user.getRole().name());
		res.setStatus(user.getStatus().name());
		return res;
	}
}