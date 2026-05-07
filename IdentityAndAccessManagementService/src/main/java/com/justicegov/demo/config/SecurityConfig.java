package com.justicegov.demo.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import lombok.RequiredArgsConstructor;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

	private final JwtAuthFilter jwtAuthFilter;

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		http.csrf(csrf -> csrf.disable())
		    .headers(headers -> headers.frameOptions(frame -> frame.disable()))
		    .authorizeHttpRequests(auth -> auth

				// 1. PUBLIC ENDPOINTS (Available to everyone)
				.requestMatchers(HttpMethod.POST, "/auth/register", "/auth/login", "/auth/forgot-password", "/auth/reset-password").permitAll()
				.requestMatchers(HttpMethod.GET, "/auth/validate").permitAll() 
				.requestMatchers("/h2-console/**", "/error").permitAll()

				// 2. ADMIN & IDENTITY MANAGEMENT (The Secure Core)
				// UPDATED: Changed approve to PUT and fixed pathing to match Controller
				.requestMatchers(HttpMethod.PUT, "/auth/approve/**").hasAuthority("ADMIN")
				.requestMatchers(HttpMethod.GET, "/auth/logs").hasAuthority("ADMIN")
				.requestMatchers(HttpMethod.PUT, "/auth/suspend/**").hasAuthority("ADMIN")
				.requestMatchers(HttpMethod.PUT, "/auth/reactivate/**").hasAuthority("ADMIN")
				.requestMatchers(HttpMethod.GET, "/auth/users/**").hasAuthority("ADMIN")

				// 3. ANALYTICS & REPORTS 
				.requestMatchers(HttpMethod.GET, "/api/reports/**", "/api/analytics/**").hasAnyAuthority("ADMIN", "AUDITOR")

				// 4. PROFILE MANAGEMENT 
				.requestMatchers(HttpMethod.GET, "/profiles/citizens/**").hasAnyAuthority("CITIZEN", "ADMIN", "CLERK")
				.requestMatchers(HttpMethod.POST, "/profiles/citizens").hasAuthority("CITIZEN")
				.requestMatchers(HttpMethod.PUT, "/profiles/citizens/**").hasAnyAuthority("CITIZEN", "ADMIN", "CLERK")
				
				.requestMatchers(HttpMethod.GET, "/profiles/lawyers/**").hasAnyAuthority("LAWYER", "ADMIN", "CLERK")
				.requestMatchers(HttpMethod.POST, "/profiles/lawyers").hasAuthority("LAWYER")
				
				.requestMatchers(HttpMethod.PATCH, "/profiles/documents/verify/**").hasAnyAuthority("CLERK", "ADMIN")

				// 5. COMPLIANCE & AUDIT OPERATIONS
				.requestMatchers(HttpMethod.POST, "/api/compliance/records").hasAuthority("COMPLIANCE_OFFICER")
				.requestMatchers(HttpMethod.GET, "/api/compliance/records").hasAnyAuthority("AUDITOR", "ADMIN")
				.requestMatchers(HttpMethod.PUT, "/api/compliance/records/*/resolve").hasAuthority("COMPLIANCE_OFFICER")

				.requestMatchers(HttpMethod.POST, "/api/audits").hasAnyAuthority("COMPLIANCE_OFFICER", "AUDITOR")
				.requestMatchers(HttpMethod.GET, "/api/audits").hasAnyAuthority("AUDITOR", "ADMIN")
				.requestMatchers(HttpMethod.PUT, "/api/audits/**").hasAnyAuthority("AUDITOR", "GOV_AUDITOR")

				// 6. CASE MANAGEMENT
				.requestMatchers(HttpMethod.GET, "/api/cases/**").hasAnyAuthority("CITIZEN", "LAWYER", "ADMIN", "CLERK", "JUDGE")
				.requestMatchers(HttpMethod.POST, "/api/cases/**").hasAnyAuthority("LAWYER", "CLERK", "ADMIN")
				.requestMatchers(HttpMethod.PUT, "/api/cases/**").hasAnyAuthority("CLERK", "ADMIN")

				// 7. JUDGEMENTS
				.requestMatchers(HttpMethod.GET, "/api/judgements/**").hasAnyAuthority("JUDGE", "CLERK", "ADMIN", "LAWYER", "CITIZEN", "COMPLIANCE_OFFICER")
				.requestMatchers(HttpMethod.POST, "/api/judgements/**").hasAuthority("JUDGE")
				.requestMatchers(HttpMethod.PATCH, "/api/judgements/**").hasAuthority("JUDGE")

				// 8. COURT ORDERS
				.requestMatchers(HttpMethod.GET, "/api/court-orders/**").hasAnyAuthority("JUDGE", "CLERK", "ADMIN", "COMPLIANCE_OFFICER")
				
				// 9. HEARINGS AND RESEARCH
				.requestMatchers(HttpMethod.GET, "/api/hearings/**").hasAnyAuthority("JUDGE", "CLERK", "REGISTRAR", "ADMIN", "LAWYER")
				.requestMatchers(HttpMethod.POST, "/api/hearings/**").hasAnyAuthority("JUDGE", "CLERK", "REGISTRAR", "ADMIN")
				.requestMatchers(HttpMethod.GET, "/api/research/**").hasAnyAuthority("RESEARCHER", "ADMIN")
				
				// 10. NOTIFICATIONS 
				.requestMatchers(HttpMethod.POST, "/api/notifications/send").hasAuthority("ADMIN")
				.requestMatchers(HttpMethod.GET, "/api/notifications").hasAuthority("ADMIN")
				.requestMatchers(HttpMethod.GET, "/api/notifications/user/**").hasAnyAuthority("USER", "ADMIN")
				.requestMatchers(HttpMethod.PUT, "/api/notifications/*/read").hasAnyAuthority("USER", "ADMIN")
				.requestMatchers(HttpMethod.DELETE, "/api/notifications/*").hasAuthority("ADMIN")

				// 11. GLOBAL FALLBACK
				.anyRequest().authenticated())
			.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
			.addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

		return http.build();
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}

	@Bean
	public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
		return config.getAuthenticationManager();
	}
}