package com.aleph.passkey;

import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.*;
import com.yubico.webauthn.exception.RegistrationFailedException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth/passkeys/add")
public class PasskeyAdditionController {

    private static final String KEY =
        "T08_PENDING_ADDITION";

    private final RelyingParty rp;
    private final PasskeyRepository repository;
    private final PasskeyLoginService loginService;
    private final PasskeyAdditionService additionService;

    public PasskeyAdditionController(
            RelyingParty rp,
            PasskeyRepository repository,
            PasskeyLoginService loginService,
            PasskeyAdditionService additionService) {

        this.rp = rp;
        this.repository = repository;
        this.loginService = loginService;
        this.additionService = additionService;
    }

    public record StartRequest(String nickname) {}

    public record FinishRequest(String credentialJson) {}

    private record PendingReauth(
        PasskeyPrincipal principal,
        String nickname,
        LoginChallengeStore.Pending assertion
    ) {}

    private record PendingAddition(
        PasskeyPrincipal principal,
        String nickname,
        PublicKeyCredentialCreationOptions options,
        Instant expiresAt
    ) {}

    private ResponseEntity<?> error(
            int status, String code) {

        return ResponseEntity.status(status)
            .cacheControl(CacheControl.noStore())
            .body(Map.of("error", code));
    }

    private ResponseEntity<String> json(String value) {

        return ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .contentType(MediaType.APPLICATION_JSON)
            .body(value);
    }

    private Object consume(HttpSession session) {

        if (session == null) {
            return null;
        }

        Object value = session.getAttribute(KEY);
        session.removeAttribute(KEY);

        return value;
    }

    @PostMapping("/reauth/start")
    public synchronized ResponseEntity<?> reauthStart(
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

        String nickname = body.nickname();

        if (nickname == null
                || nickname.isBlank()
                || nickname.length() > 80
                || nickname.chars()
                    .anyMatch(Character::isISOControl)) {

            return error(400, "INVALID_INPUT");
        }

        try {
            var assertion =
                loginService.start(principal.username());

            var pending = new LoginChallengeStore.Pending(
                principal.username(),
                assertion,
                Instant.now().plusSeconds(120)
            );

            session.setAttribute(
                KEY,
                new PendingReauth(
                    principal,
                    nickname.strip(),
                    pending
                )
            );

            return json(assertion.toCredentialsGetJson());

        } catch (BadCredentialsException ex) {

            return error(401, "REAUTHENTICATION_FAILED");
        }
    }

    @PostMapping("/reauth/finish")
    public synchronized ResponseEntity<?> reauthFinish(
            @AuthenticationPrincipal PasskeyPrincipal principal,
            @RequestBody FinishRequest body,
            HttpServletRequest request)
            throws IOException {

        if (principal == null) {
            return error(401, "AUTHENTICATION_REQUIRED");
        }

        HttpSession session = request.getSession(false);
        Object state = consume(session);

        if (!(state instanceof PendingReauth pending)
                || !principal.equals(pending.principal())
                || !Instant.now().isBefore(
                    pending.assertion().expiresAt())) {

            return error(409, "CHALLENGE_UNAVAILABLE");
        }

        try {
            var verified = loginService.verify(
                pending.assertion(),
                body.credentialJson()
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

            var handle = repository
                .getUserHandleForUsername(
                    principal.username()
                )
                .orElseThrow(() ->
                    new BadCredentialsException(
                        "ACCOUNT_CHANGED"
                    ));

            var user = UserIdentity.builder()
                .name(principal.username())
                .displayName(principal.username())
                .id(handle)
                .build();

            var options = rp.startRegistration(
                StartRegistrationOptions.builder()
                    .user(user)
                    .authenticatorSelection(
                        AuthenticatorSelectionCriteria.builder()
                            .residentKey(
                                ResidentKeyRequirement.REQUIRED)
                            .userVerification(
                                UserVerificationRequirement.REQUIRED)
                            .build()
                    )
                    .timeout(120000L)
                    .build()
            );

            session.setAttribute(
                KEY,
                new PendingAddition(
                    principal,
                    pending.nickname(),
                    options,
                    Instant.now().plusSeconds(120)
                )
            );

            return json(options.toCredentialsCreateJson());

        } catch (BadCredentialsException ex) {

            return error(401, "REAUTHENTICATION_FAILED");
        }
    }

    @PostMapping("/finish")
    public synchronized ResponseEntity<?> finish(
            @AuthenticationPrincipal PasskeyPrincipal principal,
            @RequestBody FinishRequest body,
            HttpServletRequest request) {

        if (principal == null) {
            return error(401, "AUTHENTICATION_REQUIRED");
        }

        Object state = consume(request.getSession(false));

        if (!(state instanceof PendingAddition pending)
                || !principal.equals(pending.principal())
                || !Instant.now().isBefore(
                    pending.expiresAt())) {

            return error(409, "CHALLENGE_UNAVAILABLE");
        }

        if (body.credentialJson() == null
                || body.credentialJson().isBlank()
                || body.credentialJson().length() > 131072) {

            return error(400, "INVALID_CREDENTIAL");
        }

        try {
            var credential = PublicKeyCredential
                .parseRegistrationResponseJson(
                    body.credentialJson()
                );

            var result = rp.finishRegistration(
                FinishRegistrationOptions.builder()
                    .request(pending.options())
                    .response(credential)
                    .build()
            );

            if (!result.isUserVerified()) {
                return error(
                    400, "USER_VERIFICATION_REQUIRED"
                );
            }

            additionService.add(
                principal,
                pending.options().getUser().getId(),
                pending.nickname(),
                result,
                pending.expiresAt()
            );

            return ResponseEntity.status(201)
                .cacheControl(CacheControl.noStore())
                .body(Map.of("status", "PASSKEY_ADDED"));

        } catch (DuplicateKeyException ex) {

            return error(409, "CREDENTIAL_UNAVAILABLE");

        } catch (BadCredentialsException ex) {

            return error(401, "ADDITION_VERIFICATION_FAILED");

        } catch (IOException
                | RegistrationFailedException
                | IllegalArgumentException ex) {

            return error(
                400, "REGISTRATION_VERIFICATION_FAILED"
            );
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