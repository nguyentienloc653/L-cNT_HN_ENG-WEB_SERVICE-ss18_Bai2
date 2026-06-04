package com.example.session18_ex2.service;

import com.example.session18_ex2.dto.LoginRequest;
import com.example.session18_ex2.dto.RegisterRequest;

public interface UserService {
    String register(RegisterRequest registerRequest);
    String login(LoginRequest loginRequest);
}