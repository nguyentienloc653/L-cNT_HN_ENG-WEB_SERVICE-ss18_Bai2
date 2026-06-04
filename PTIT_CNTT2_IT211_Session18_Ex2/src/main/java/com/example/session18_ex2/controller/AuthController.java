package com.example.session18_ex2.controller;

import com.example.session18_ex2.dto.AuthResponse;
import com.example.session18_ex2.dto.LoginRequest;
import com.example.session18_ex2.dto.RegisterRequest;
import com.example.session18_ex2.service.UserService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserService userService;

    public AuthController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/register")
    public ResponseEntity<String> registerUser(@Valid @RequestBody RegisterRequest registerRequest) {
        String result = userService.register(registerRequest);
        return ResponseEntity.ok(result);
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> authenticateUser(@Valid @RequestBody LoginRequest loginRequest) {
        String jwt = userService.login(loginRequest);
        return ResponseEntity.ok(new AuthResponse(jwt));
    }
}