package com.takebox.api.admin.web;

import com.takebox.api.admin.dto.AdminDtos;
import com.takebox.api.admin.service.AdminService;
import com.takebox.api.admin.service.AdminService.Caller;
import com.takebox.api.common.web.ClientIp;
import com.takebox.api.settings.AppSettings;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** /api/v1/admin — só passa ao AdminService (que confirma que quem pede é admin). */
@RestController
@RequestMapping("/api/v1/admin")
public class AdminController {

    private final AdminService admin;

    public AdminController(AdminService admin) {
        this.admin = admin;
    }

    @GetMapping("/stats")
    public AdminDtos.Stats stats(@AuthenticationPrincipal Jwt jwt, HttpServletRequest req) {
        return admin.stats(caller(jwt, req));
    }

    @GetMapping("/system")
    public AdminDtos.SystemStatus system(@AuthenticationPrincipal Jwt jwt, HttpServletRequest req) {
        return admin.system(caller(jwt, req));
    }

    @GetMapping("/settings")
    public AppSettings settings(@AuthenticationPrincipal Jwt jwt, HttpServletRequest req) {
        return admin.settings(caller(jwt, req));
    }

    @PutMapping("/settings")
    public AppSettings saveSettings(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody AppSettings body, HttpServletRequest req) {
        return admin.saveSettings(caller(jwt, req), body);
    }

    @GetMapping("/users")
    public AdminDtos.Page<AdminDtos.AdminUser> users(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(required = false) @Size(max = 100) String q,
            @RequestParam(required = false) String role,
            @RequestParam(required = false) String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            HttpServletRequest req) {
        return admin.users(caller(jwt, req), q, role, status, page, size);
    }

    @GetMapping("/users/{id}")
    public AdminDtos.UserDetail user(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, HttpServletRequest req) {
        return admin.user(caller(jwt, req), id);
    }

    @PatchMapping("/users/{id}")
    public AdminDtos.AdminUser update(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, @Valid @RequestBody AdminDtos.UpdateUser body, HttpServletRequest req) {
        return admin.update(caller(jwt, req), id, body);
    }

    @PostMapping("/users/{id}/suspend")
    public AdminDtos.AdminUser suspend(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, @Valid @RequestBody AdminDtos.Suspend body, HttpServletRequest req) {
        return admin.suspend(caller(jwt, req), id, body.reason());
    }

    @PostMapping("/users/{id}/reactivate")
    public AdminDtos.AdminUser reactivate(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, HttpServletRequest req) {
        return admin.reactivate(caller(jwt, req), id);
    }

    @PostMapping("/users/{id}/admin")
    public AdminDtos.AdminUser setAdmin(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, @RequestBody AdminDtos.SetAdmin body, HttpServletRequest req) {
        return admin.setAdmin(caller(jwt, req), id, body.admin());
    }

    @PostMapping("/users/{id}/verify-email")
    public AdminDtos.AdminUser verifyEmail(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, HttpServletRequest req) {
        return admin.markEmailVerified(caller(jwt, req), id);
    }

    @PostMapping("/users/{id}/password-reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void passwordReset(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, HttpServletRequest req) {
        admin.sendPasswordReset(caller(jwt, req), id);
    }

    @PostMapping("/users/{id}/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logoutAll(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, HttpServletRequest req) {
        admin.endSessions(caller(jwt, req), id);
    }

    @DeleteMapping("/users/{id}/sessions/{sessionId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logoutSession(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, @PathVariable String sessionId, HttpServletRequest req) {
        admin.endSession(caller(jwt, req), id, sessionId);
    }

    @DeleteMapping("/users/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@AuthenticationPrincipal Jwt jwt, @PathVariable String id, HttpServletRequest req) {
        admin.delete(caller(jwt, req), id);
    }

    @GetMapping("/audit")
    public AdminDtos.Page<AdminDtos.AuditView> audit(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String target,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            HttpServletRequest req) {
        return admin.audit(caller(jwt, req), action, target, page, size);
    }

    private static Caller caller(Jwt jwt, HttpServletRequest req) {
        return new Caller(jwt.getSubject(), ClientIp.of(req));
    }
}
