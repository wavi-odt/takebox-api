package com.takebox.api.user.web;

import com.takebox.api.user.dto.MeRequests;
import com.takebox.api.user.dto.UserResponse;
import com.takebox.api.user.service.UserService;
import com.takebox.api.user.service.UserService.Caller;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** /api/v1/me — a conta de quem tem sessão. Só lê o token e passa ao UserService. */
@RestController
@RequestMapping("/api/v1/me")
public class MeController {

    private final UserService users;

    public MeController(UserService users) {
        this.users = users;
    }

    @GetMapping
    public UserResponse me(@AuthenticationPrincipal Jwt jwt) {
        return users.me(caller(jwt));
    }

    @PatchMapping
    public UserResponse update(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody MeRequests.Update body) {
        return users.update(caller(jwt), body);
    }

    @PostMapping("/password")
    public UserResponse changePassword(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody MeRequests.ChangePassword body, HttpServletResponse res) {
        return users.changePassword(caller(jwt), body, res);
    }

    @PostMapping("/email")
    public UserResponse changeEmail(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody MeRequests.ChangeEmail body) {
        return users.changeEmail(caller(jwt), body);
    }

    @GetMapping("/export")
    public ResponseEntity<Map<String, Object>> export(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"takebox-account.json\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(users.export(caller(jwt)));
    }

    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody(required = false) MeRequests.Delete body, HttpServletResponse res) {
        users.delete(caller(jwt), body, res);
    }

    private static Caller caller(Jwt jwt) {
        Object authTime = jwt.getClaims().get("auth_time");
        long t = authTime instanceof Number n ? n.longValue() : 0L;
        return new Caller(jwt.getSubject(), jwt.getClaimAsString("sid"), t);
    }
}
