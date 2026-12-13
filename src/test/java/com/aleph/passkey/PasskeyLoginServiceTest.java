package com.aleph.passkey;

import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.RelyingPartyIdentity;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.BadCredentialsException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PasskeyLoginServiceTest {

    private static final String USER =
        "t08_demo_a";

    private final PasskeyRepository repository =
        mock(PasskeyRepository.class);

    private final JdbcTemplate jdbc =
        mock(JdbcTemplate.class);

    private PasskeyLoginService service;

    @BeforeEach
    void setUp() {

        var credential =
            PublicKeyCredentialDescriptor.builder()
                .id(new ByteArray(
                    new byte[]{1, 2, 3, 4}))
                .build();

        when(repository.getCredentialIdsForUsername(USER))
            .thenReturn(Set.of(credential));

        when(repository.getUserHandleForUsername(USER))
            .thenReturn(Optional.of(
                new ByteArray(new byte[32])
            ));

        var rp = RelyingParty.builder()
            .identity(
                RelyingPartyIdentity.builder()
                    .id("localhost")
                    .name("ALEPH T08 Test")
                    .build()
            )
            .credentialRepository(repository)
            .origins(Set.of("http://localhost:8086"))
            .validateSignatureCounter(true)
            .build();

        service = new PasskeyLoginService(
            rp, repository, jdbc
        );
    }

    @Test
    void loginChallengesAreDifferent() {

        var first = service.start(USER);
        var second = service.start(USER);

        assertNotEquals(
            first.getPublicKeyCredentialRequestOptions()
                .getChallenge(),

            second.getPublicKeyCredentialRequestOptions()
                .getChallenge()
        );

        verifyNoInteractions(jdbc);
    }

    @Test
    void assertionIsBoundToExpectedUser()
            throws Exception {

        var request = service.start(USER);

        assertEquals(
            USER,
            request.getUsername().orElseThrow()
        );

        assertEquals(
            1,
            request
                .getPublicKeyCredentialRequestOptions()
                .getAllowCredentials()
                .orElseThrow()
                .size()
        );

        var json = request.toCredentialsGetJson();

        assertTrue(json.contains("\"publicKey\""));
        assertTrue(json.contains("\"challenge\""));
        assertTrue(json.contains("\"required\""));

        verifyNoInteractions(jdbc);
    }

    @Test
    void unknownAccountIsRejected() {

        when(repository.getCredentialIdsForUsername(
                "t08_unknown"))
            .thenReturn(Set.of());

        assertThrows(
            BadCredentialsException.class,
            () -> service.start("t08_unknown")
        );

        verifyNoInteractions(jdbc);
    }

    @Test
    void invalidUsernameIsRejected() {

        assertThrows(
            BadCredentialsException.class,
            () -> service.start("invalid username")
        );

        verifyNoInteractions(jdbc);
    }

    @Test
    void malformedAssertionIsRejectedBeforeDatabaseUpdate() {

        var pending = new LoginChallengeStore.Pending(
            USER,
            service.start(USER),
            Instant.now().plusSeconds(120)
        );

        assertThrows(
            BadCredentialsException.class,
            () -> service.verify(
                pending, "not valid JSON"
            )
        );

        verifyNoInteractions(jdbc);
    }
}