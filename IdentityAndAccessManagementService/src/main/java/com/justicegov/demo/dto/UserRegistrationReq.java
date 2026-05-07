package com.justicegov.demo.dto;

import com.justicegov.demo.model.UserRole;

import lombok.Data;

@Data
public class UserRegistrationReq {
    private String name;
    private String email;
    private String phone;
    private String password;
    private UserRole role; 
}