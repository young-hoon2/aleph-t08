package com.aleph.passkey;

import com.yubico.webauthn.AssertionRequest;

import jakarta.servlet.http.HttpSession;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

import org.springframework.stereotype.Component;

@Component
public class LoginChallengeStore {

    private static final String KEY =
        "T08_PENDING_LOGIN";

    public record Pending(
        String username,
        AssertionRequest assertionRequest,
        Instant expiresAt
    ) {
        public Pending {
            Objects.requireNonNull(username);
            Objects.requireNonNull(assertionRequest);
            Objects.requireNonNull(expiresAt);
        }
    }

    public synchronized void save(
            HttpSession session,
            Pending pending) {

        Objects.requireNonNull(session);
        Objects.requireNonNull(pending);

        session.setAttribute(KEY, pending);
    }

    public synchronized Optional<Pending> consume(
            HttpSession session) {

        if (session == null) {
            return Optional.empty();
        }

        Object value = session.getAttribute(KEY);

        // Consume before attempting assertion verification.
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