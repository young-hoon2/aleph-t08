package com.aleph.passkey;

import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.*;
import com.yubico.webauthn.exception.RegistrationFailedException;

import jakarta.servlet.http.HttpServletRequest;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Map;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class RegistrationController {

    private static final SecureRandom RANDOM =
        new SecureRandom();

    private final RelyingParty rp;
    private final PasskeyRepository repository;
    private final RegistrationChallengeStore challenges;
    private final RegistrationService registrationService;

    public RegistrationController(
            RelyingParty rp,
            PasskeyRepository repository,
            RegistrationChallengeStore challenges,
            RegistrationService registrationService) {

        this.rp = rp;
        this.repository = repository;
        this.challenges = challenges;
        this.registrationService = registrationService;
    }

    public record StartRequest(
        String username,
        String nickname
    ) {}

    public record FinishRequest(
        String credentialJson
    ) {}

    private ResponseEntity<?> error(
            int status, String code) {

        return ResponseEntity.status(status)
            .body(Map.of("error", code));
    }

    @GetMapping("/csrf")
    public Map<String, String> csrf(CsrfToken token) {

        return Map.of(
            "headerName", token.getHeaderName(),
            "token", token.getToken()
        );
    }

    @PostMapping("/register/start")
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

        String username = body.username();
        String nickname = body.nickname();

        if (username == null
                || !username.matches(
                    "^[a-z0-9][a-z0-9_-]{2,49}$")
                || nickname == null
                || nickname.isBlank()
                || nickname.length() > 80
                || nickname.chars()
                    .anyMatch(Character::isISOControl)) {

            return error(400, "INVALID_INPUT");
        }

        if (repository
                .getUserHandleForUsername(username)
                .isPresent()) {

            return error(409, "ACCOUNT_UNAVAILABLE");
        }

        byte[] handle = new byte[32];
        RANDOM.nextBytes(handle);

        UserIdentity user = UserIdentity.builder()
            .name(username)
            .displayName(username)
            .id(new ByteArray(handle))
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

        challenges.save(
            session,
            new RegistrationChallengeStore.Pending(
                username,
                nickname.strip(),
                options,
                Instant.now().plusSeconds(120)
            )
        );

        return ResponseEntity.ok()
            .contentType(MediaType.APPLICATION_JSON)
            .body(options.toCredentialsCreateJson());
    }

    @PostMapping("/register/finish")
    public ResponseEntity<?> finish(
            @RequestBody FinishRequest body,
            HttpServletRequest request,
            Authentication authentication) {

        if (authentication != null) {
            return error(403, "ALREADY_AUTHENTICATED");
        }

        var pending = challenges.consume(
            request.getSession(false)
        );

        if (pending.isEmpty()) {
            return error(409, "CHALLENGE_UNAVAILABLE");
        }

        var saved = pending.get();

        if (body.credentialJson() == null
                || body.credentialJson().length() > 131072) {

            return error(400, "INVALID_CREDENTIAL");
        }

        try {
            var credential =
                PublicKeyCredential
                    .parseRegistrationResponseJson(
                        body.credentialJson()
                    );

            var result = rp.finishRegistration(
                FinishRegistrationOptions.builder()
                    .request(saved.options())
                    .response(credential)
                    .build()
            );

            if (!result.isUserVerified()) {
                return error(
                    400, "USER_VERIFICATION_REQUIRED"
                );
            }

            registrationService.createAccount(
                saved.username(),
                saved.nickname(),
                saved.options().getUser().getId(),
                result
            );

            return ResponseEntity.status(201)
                .body(Map.of(
                    "status", "REGISTERED",
                    "username", saved.username()
                ));

        } catch (IOException
                | RegistrationFailedException
                | IllegalArgumentException ex) {

            return error(
                400, "REGISTRATION_VERIFICATION_FAILED"
            );

        } catch (DuplicateKeyException ex) {

            return error(409, "ACCOUNT_UNAVAILABLE");
        }
    }

    @PostMapping("/register/cancel")
    public ResponseEntity<?> cancel(
            HttpServletRequest request) {

        challenges.cancel(request.getSession(false));

        return ResponseEntity.ok(
            Map.of("status", "CANCELLED")
        );
    }
}