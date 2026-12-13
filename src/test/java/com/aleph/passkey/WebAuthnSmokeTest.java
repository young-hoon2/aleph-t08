package com.aleph.passkey;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.UserIdentity;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class WebAuthnSmokeTest {

    private RelyingParty createRelyingParty() {
        CredentialRepository repository =
                mock(CredentialRepository.class);

        when(repository.getCredentialIdsForUsername(
                "t08-build-check"))
                .thenReturn(Set.of());

        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder()
                        .id("localhost")
                        .name("ALEPH T08")
                        .build())
                .credentialRepository(repository)
                .origins(Set.of("http://localhost:8085"))
                .build();
    }

    @Test
    void registrationChallengesAreDifferent() {
        RelyingParty rp = createRelyingParty();

        UserIdentity user = UserIdentity.builder()
                .name("t08-build-check")
                .displayName("Synthetic test account")
                .id(new ByteArray(new byte[]{1, 2, 3, 4}))
                .build();

        StartRegistrationOptions options =
                StartRegistrationOptions.builder()
                        .user(user)
                        .build();

        var first = rp.startRegistration(options);
        var second = rp.startRegistration(options);

        assertNotNull(first.getChallenge());
        assertNotEquals(
                first.getChallenge(),
                second.getChallenge()
        );
    }

    @Test
    void registrationOptionsCanBeSerialized()
            throws Exception {

        RelyingParty rp = createRelyingParty();

        UserIdentity user = UserIdentity.builder()
                .name("t08-build-check")
                .displayName("Synthetic test account")
                .id(new ByteArray(new byte[]{5, 6, 7, 8}))
                .build();

        var options = rp.startRegistration(
                StartRegistrationOptions.builder()
                        .user(user)
                        .build()
        );

        String json = options.toCredentialsCreateJson();

        assertTrue(json.contains("\"publicKey\""));
        assertTrue(json.contains("\"challenge\""));
        assertTrue(json.contains("localhost"));
    }
}