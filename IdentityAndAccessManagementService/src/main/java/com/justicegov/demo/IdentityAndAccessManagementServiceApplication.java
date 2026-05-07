package com.justicegov.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.openfeign.EnableFeignClients;

@SpringBootApplication
@EnableFeignClients
public class IdentityAndAccessManagementServiceApplication {

	public static void main(String[] args) {
		SpringApplication.run(IdentityAndAccessManagementServiceApplication.class, args);
	}

}
