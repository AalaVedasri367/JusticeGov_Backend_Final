package com.justicegov.demo.dto;

import lombok.Data;

@Data
public class ResetPasswordReq {
    private String email;        
    private String resetToken;   
    private String newPassword;
}