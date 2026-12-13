package com.aleph.passkey;

import com.yubico.webauthn.data.PublicKeyCredential;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth/passkeys/delete")
public class PasskeyDeletionController {

    private static final String KEY =
        "T08_PENDING_DELETION";

    private final PasskeyLoginService loginService;
    private final PasskeyDeletionService deletionService;

    public PasskeyDeletionController(
            PasskeyLoginService loginService,
            PasskeyDeletionService deletionService) {

        this.loginService = loginService;
        this.deletionService = deletionService;
    }

    public record StartRequest(
        String credentialId
    ) {}

    public record FinishRequest(
        String credentialJson
    ) {}

    private record Pending(
        PasskeyPrincipal principal,
        byte[] target,
        LoginChallengeStore.Pending assertion
    ) {}

    private ResponseEntity<?> error(
            int status, String code) {

        return ResponseEntity.status(status)
            .cacheControl(CacheControl.noStore())
            .body(Map.of("error", code));
    }

    private Object consume(HttpSession session) {

        if (session == null) {
            return null;
        }

        Object value = session.getAttribute(KEY);
        session.removeAttribute(KEY);

        return value;
    }

    @PostMapping("/start")
    public synchronized ResponseEntity<?> start(
            @AuthenticationPrincipal PasskeyPrincipal principal,
            @RequestBody StartRequest body,
            HttpServletRequest request)
            throws IOException {

        if (principal == null) {
            return error(401, "AUTHENTICATION_REQUIRED");
        }

        HttpSession session = request.getSession(false);

        if (session == null) {
            return error(401, "AUTHENTICATION_REQUIRED");
        }

        session.removeAttribute(KEY);

        String encoded = body.credentialId();

        if (encoded == null
                || encoded.isBlank()
                || encoded.length() > 4096
                || !encoded.matches("^[A-Za-z0-9_-]+$")) {

            return error(400, "INVALID_CREDENTIAL");
        }

        try {
            byte[] target =
                Base64.getUrlDecoder().decode(encoded);

            if (target.length == 0
                    || !Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString(target)
                        .equals(encoded)) {

                return error(400, "INVALID_CREDENTIAL");
            }

            deletionService.validateTarget(
                principal, target
            );

            var assertion =
                loginService.start(principal.username());

            var saved = new LoginChallengeStore.Pending(
                principal.username(),
                assertion,
                Instant.now().plusSeconds(120)
            );

            session.setAttribute(
                KEY,
                new Pending(principal, target, saved)
            );

            return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .body(assertion.toCredentialsGetJson());

        } catch (PasskeyDeletionService.Rejected ex) {

            return error(ex.status(), ex.getMessage());

        } catch (BadCredentialsException ex) {

            return error(401, "REAUTHENTICATION_FAILED");

        } catch (IllegalArgumentException ex) {

            return error(400, "INVALID_CREDENTIAL");
        }
    }

    @PostMapping("/finish")
    public synchronized ResponseEntity<?> finish(
            @AuthenticationPrincipal PasskeyPrincipal principal,
            @RequestBody FinishRequest body,
            HttpServletRequest request,
            HttpServletResponse response) {

        if (principal == null) {
            return error(401, "AUTHENTICATION_REQUIRED");
        }

        Object state = consume(request.getSession(false));

        if (!(state instanceof Pending pending)
                || !principal.equals(pending.principal())
                || !Instant.now().isBefore(
                    pending.assertion().expiresAt())) {

            return error(409, "CHALLENGE_UNAVAILABLE");
        }

        String credentialJson = body.credentialJson();

        if (credentialJson == null
                || credentialJson.isBlank()
                || credentialJson.length() > 131072) {

            return error(400, "INVALID_CREDENTIAL");
        }

        try {
            var credential = PublicKeyCredential
                .parseAssertionResponseJson(credentialJson);

            byte[] survivor = credential.getId().getBytes();

            if (Arrays.equals(
                    pending.target(), survivor)) {

                return error(
                    409, "SURVIVING_PASSKEY_REQUIRED"
                );
            }

            var verified = loginService.verify(
                pending.assertion(),
                credentialJson
            );

            if (verified.userId() != principal.userId()
                    || !verified.username().equals(
                        principal.username())
                    || verified.authVersion() !=
                        principal.authVersion()) {

                return error(
                    401, "REAUTHENTICATION_FAILED"
                );
            }

            deletionService.delete(
                principal,
                pending.target(),
                survivor,
                pending.assertion().expiresAt()
            );

            var authentication = SecurityContextHolder
                .getContext().getAuthentication();

            new SecurityContextLogoutHandler()
                .logout(request, response, authentication);

            return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(Map.of(
                    "status", "PASSKEY_DELETED",
                    "reauthenticationRequired", true
                ));

        } catch (PasskeyDeletionService.Rejected ex) {

            return error(ex.status(), ex.getMessage());

        } catch (BadCredentialsException ex) {

            return error(401, "REAUTHENTICATION_FAILED");

        } catch (IOException | IllegalArgumentException ex) {

            return error(400, "INVALID_CREDENTIAL");
        }
    }

    @PostMapping("/cancel")
    public synchronized ResponseEntity<?> cancel(
            @AuthenticationPrincipal PasskeyPrincipal principal,
            HttpServletRequest request) {

        if (principal == null) {
            return error(401, "AUTHENTICATION_REQUIRED");
        }

        consume(request.getSession(false));

        return ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .body(Map.of("status", "CANCELLED"));
    }
}