package com.aleph.passkey;

import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;

import jakarta.servlet.http.HttpSession;

import java.time.Instant;
import java.util.Optional;

import org.springframework.stereotype.Component;

@Component
public class RegistrationChallengeStore {

    private static final String KEY =
        "T08_PENDING_REGISTRATION";

    public record Pending(
        String username,
        String nickname,
        PublicKeyCredentialCreationOptions options,
        Instant expiresAt
    ) {}

    public synchronized void save(
            HttpSession session,
            Pending pending) {

        session.setAttribute(KEY, pending);
    }

    public synchronized Optional<Pending> consume(
            HttpSession session) {

        if (session == null) {
            return Optional.empty();
        }

        Object value = session.getAttribute(KEY);

        // Remove before attempting verification.
        session.removeAttribute(KEY);

        if (!(value instanceof Pending pending)) {
            return Optional.empty();
        }

        if (!Instant.now().isBefore(pending.expiresAt())) {
            return Optional.empty();
        }

        return Optional.of(pending);
    }

    public synchronized void cancel(
            HttpSession session) {

        if (session != null) {
            session.removeAttribute(KEY);
        }
    }
}