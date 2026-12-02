package com.takebox.api.auth.web;

import com.takebox.api.auth.dto.AuthRequests;
import com.takebox.api.auth.service.AuthService;
import com.takebox.api.common.web.ClientIp;
import com.takebox.api.security.AuthCookies;
import com.takebox.api.user.dto.UserResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** /api/v1/auth — só recebe o pedido e passa ao AuthService. */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService auth;

    public AuthController(AuthService auth) {
        this.auth = auth;
    }

    /** Dá o cookie XSRF-TOKEN ao frontend antes do primeiro POST. */
    @GetMapping("/csrf")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void csrf() {}

    @PostMapping("/signup")
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse signup(@Valid @RequestBody AuthRequests.Signup body, HttpServletRequest req, HttpServletResponse res) {
        return auth.signup(body, ClientIp.of(req), res);
    }

    @PostMapping("/login")
    public UserResponse login(@Valid @RequestBody AuthRequests.Login body, HttpServletRequest req, HttpServletResponse res) {
        return auth.login(body, ClientIp.of(req), res);
    }

    @PostMapping("/code")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void requestCode(@Valid @RequestBody AuthRequests.RequestCode body, HttpServletRequest req) {
        auth.requestCode(body, ClientIp.of(req));
    }

    @PostMapping("/code/verify")
    public UserResponse verifyCode(@Valid @RequestBody AuthRequests.VerifyCode body, HttpServletRequest req, HttpServletResponse res) {
        return auth.verifyCode(body, ClientIp.of(req), res);
    }

    @PostMapping("/refresh")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void refresh(HttpServletRequest req, HttpServletResponse res) {
        auth.refresh(AuthCookies.read(req, AuthCookies.REFRESH).orElse(null), ClientIp.of(req), res);
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(HttpServletRequest req, HttpServletResponse res) {
        auth.logout(AuthCookies.read(req, AuthCookies.REFRESH).orElse(null), AuthCookies.read(req, AuthCookies.ACCESS).orElse(null), res);
    }

    @PostMapping("/password-reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void requestPasswordReset(@Valid @RequestBody AuthRequests.RequestPasswordReset body, HttpServletRequest req) {
        auth.requestPasswordReset(body, ClientIp.of(req));
    }

    @PostMapping("/password-reset/confirm")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void confirmPasswordReset(@Valid @RequestBody AuthRequests.ConfirmPasswordReset body, HttpServletRequest req) {
        auth.confirmPasswordReset(body, ClientIp.of(req));
    }

    @PostMapping("/email/verify")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void verifyEmail(@Valid @RequestBody AuthRequests.EmailToken body) {
        auth.verifyEmail(body);
    }

    @PostMapping("/email/confirm")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void confirmEmailChange(@Valid @RequestBody AuthRequests.EmailToken body) {
        auth.confirmEmailChange(body);
    }
}
