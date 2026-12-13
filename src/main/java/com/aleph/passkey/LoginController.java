package com.aleph.passkey;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class LoginController {

    private final PasskeyLoginService loginService;
    private final LoginChallengeStore challenges;
    private final SecurityContextRepository contexts;

    public LoginController(
            PasskeyLoginService loginService,
            LoginChallengeStore challenges,
            SecurityContextRepository contexts) {

        this.loginService = loginService;
        this.challenges = challenges;
        this.contexts = contexts;
    }

    public record StartRequest(String username) {}

    public record FinishRequest(String credentialJson) {}

    private ResponseEntity<?> error(
            int status, String code) {

        return ResponseEntity.status(status)
            .cacheControl(CacheControl.noStore())
            .body(Map.of("error", code));
    }

    @PostMapping("/login/start")
    public ResponseEntity<?> start(
            @RequestBody StartRequest body,
            HttpServletRequest request,
            Authentication authentication)
            throws IOException {

        if (authentication != null) {
            return error(403, "ALREADY_AUTHENTICATED");
        }

        var session = request.getSession(true);

        challenges.cancel(session);

        try {
            var assertion =
                loginService.start(body.username());

            challenges.save(
                session,
                new LoginChallengeStore.Pending(
                    body.username(),
                    assertion,
                    Instant.now().plusSeconds(120)
                )
            );

            return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .body(assertion.toCredentialsGetJson());

        } catch (BadCredentialsException ex) {

            return error(
                401, "LOGIN_VERIFICATION_FAILED"
            );
        }
    }

    @PostMapping("/login/finish")
    public ResponseEntity<?> finish(
            @RequestBody FinishRequest body,
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) {

        var pending = challenges.consume(
            request.getSession(false)
        );

        if (pending.isEmpty()) {

            return error(
                409, "CHALLENGE_UNAVAILABLE"
            );
        }

        if (authentication != null) {
            return error(403, "ALREADY_AUTHENTICATED");
        }

        try {
            var verified = loginService.verify(
                pending.get(),
                body.credentialJson()
            );

            var principal = new PasskeyPrincipal(
                verified.userId(),
                verified.username(),
                verified.authVersion()
            );

            // Discard the pre-authentication session,
            // including the old CSRF token and challenges.
            var oldSession = request.getSession(false);

            if (oldSession == null) {
                return error(409, "CHALLENGE_UNAVAILABLE");
            }

            oldSession.invalidate();

            request.getSession(true);

            var authenticated =
                UsernamePasswordAuthenticationToken
                    .authenticated(
                        principal,
                        null,
                        List.of(
                            new SimpleGrantedAuthority(
                                "ROLE_USER"
                            )
                        )
                    );

            var context =
                SecurityContextHolder.createEmptyContext();

            context.setAuthentication(authenticated);

            SecurityContextHolder.setContext(context);

            contexts.saveContext(
                context, request, response
            );

            return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(Map.of(
                    "status", "AUTHENTICATED",
                    "username", verified.username()
                ));

        } catch (BadCredentialsException ex) {

            return error(
                401, "LOGIN_VERIFICATION_FAILED"
            );
        }
    }

    @PostMapping("/login/cancel")
    public ResponseEntity<?> cancel(
            HttpServletRequest request) {

        challenges.cancel(request.getSession(false));

        return ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .body(Map.of("status", "CANCELLED"));
    }

    @GetMapping("/me")
    public ResponseEntity<?> me(
            Authentication authentication) {

        if (authentication == null
                || !(authentication.getPrincipal()
                    instanceof PasskeyPrincipal principal)) {

            return error(
                401, "AUTHENTICATION_REQUIRED"
            );
        }

        return ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .body(Map.of(
                "authenticated", true,
                "username", principal.username()
            ));
    }
}