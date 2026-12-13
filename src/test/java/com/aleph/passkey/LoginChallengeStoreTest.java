package com.aleph.passkey;

import com.yubico.webauthn.AssertionRequest;

import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LoginChallengeStoreTest {

    private final LoginChallengeStore store =
        new LoginChallengeStore();

    private LoginChallengeStore.Pending pending(
            String username,
            Instant expiresAt) {

        return new LoginChallengeStore.Pending(
            username,
            mock(AssertionRequest.class),
            expiresAt
        );
    }

    @Test
    void validChallengeCanBeConsumedOnlyOnce() {

        var session = new MockHttpSession();

        var saved = pending(
            "t08_demo_a",
            Instant.now().plusSeconds(120)
        );

        store.save(session, saved);

        assertSame(
            saved,
            store.consume(session).orElseThrow()
        );

        assertTrue(store.consume(session).isEmpty());
    }

    @Test
    void expiredChallengeIsRejectedAndRemoved() {

        var session = new MockHttpSession();

        store.save(
            session,
            pending(
                "t08_demo_a",
                Instant.now().minusSeconds(1)
            )
        );

        assertTrue(store.consume(session).isEmpty());

        assertNull(
            session.getAttribute("T08_PENDING_LOGIN")
        );
    }

    @Test
    void cancelledChallengeCannotBeConsumed() {

        var session = new MockHttpSession();

        store.save(
            session,
            pending(
                "t08_demo_a",
                Instant.now().plusSeconds(120)
            )
        );

        store.cancel(session);

        assertTrue(store.consume(session).isEmpty());
    }

    @Test
    void newChallengeReplacesPreviousChallenge() {

        var session = new MockHttpSession();

        var first = pending(
            "t08_demo_a",
            Instant.now().plusSeconds(120)
        );

        var second = pending(
            "t08_demo_b",
            Instant.now().plusSeconds(120)
        );

        store.save(session, first);
        store.save(session, second);

        assertSame(
            second,
            store.consume(session).orElseThrow()
        );

        assertTrue(store.consume(session).isEmpty());
    }

    @Test
    void challengesAreIsolatedBetweenSessions() {

        var sessionA = new MockHttpSession();
        var sessionB = new MockHttpSession();

        var first = pending(
            "t08_demo_a",
            Instant.now().plusSeconds(120)
        );

        var second = pending(
            "t08_demo_b",
            Instant.now().plusSeconds(120)
        );

        store.save(sessionA, first);

        assertTrue(store.consume(sessionB).isEmpty());

        store.save(sessionB, second);

        assertSame(
            first,
            store.consume(sessionA).orElseThrow()
        );

        assertSame(
            second,
            store.consume(sessionB).orElseThrow()
        );
    }

    @Test
    void missingSessionIsHandledSafely() {

        assertTrue(store.consume(null).isEmpty());

        assertDoesNotThrow(() -> store.cancel(null));
    }

    @Test
    void registrationStateIsNotModified() {

        var session = new MockHttpSession();
        var registrationState = new Object();

        session.setAttribute(
            "T08_PENDING_REGISTRATION",
            registrationState
        );

        store.save(
            session,
            pending(
                "t08_demo_a",
                Instant.now().plusSeconds(120)
            )
        );

        store.consume(session);
        store.cancel(session);

        assertSame(
            registrationState,
            session.getAttribute("T08_PENDING_REGISTRATION")
        );
    }
}