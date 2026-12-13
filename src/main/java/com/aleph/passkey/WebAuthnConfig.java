package com.aleph.passkey;

import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.AttestationConveyancePreference;

import java.net.URI;
import java.util.Set;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class WebAuthnConfig {

    @Bean
    RelyingParty relyingParty(
            PasskeyRepository repository,
            @Value("${aleph.webauthn.rp-id}")
            String rpId,
            @Value("${aleph.webauthn.origin}")
            String origin) {

        URI uri = URI.create(origin);

        boolean local =
            "localhost".equals(rpId)
            && "http".equals(uri.getScheme());

        boolean secure =
            "https".equals(uri.getScheme());

        if (!rpId.equals(uri.getHost())
                || (!local && !secure)
                || uri.getUserInfo() != null
                || uri.getQuery() != null
                || uri.getFragment() != null
                || !uri.getPath().isEmpty()) {

            throw new IllegalStateException(
                "Invalid WebAuthn origin configuration"
            );
        }

        return RelyingParty.builder()
            .identity(
                RelyingPartyIdentity.builder()
                    .id(rpId)
                    .name("ALEPH T08 Private Workspace")
                    .build()
            )
            .credentialRepository(repository)
            .origins(Set.of(origin))
            .attestationConveyancePreference(
                AttestationConveyancePreference.NONE
            )
            .validateSignatureCounter(true)
            .build();
    }
}