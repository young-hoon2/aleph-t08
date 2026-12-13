package com.aleph.passkey;

import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.data.ByteArray;

import java.time.Instant;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PasskeyAdditionService {

    private final JdbcTemplate jdbc;

    public PasskeyAdditionService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional
    public void add(
            PasskeyPrincipal principal,
            ByteArray expectedHandle,
            String nickname,
            RegistrationResult result,
            Instant expiresAt) {

        // Serialize credential changes for this account.
        var handle = jdbc.query(
            """
            SELECT user_handle
            FROM public.users
            WHERE id = ?
              AND username = ?
              AND auth_version = ?
            FOR UPDATE
            """,
            (rs, rowNum) ->
                new ByteArray(rs.getBytes("user_handle")),
            principal.userId(),
            principal.username(),
            principal.authVersion()
        ).stream().findFirst()
            .orElseThrow(() ->
                new BadCredentialsException("ACCOUNT_CHANGED"));

        if (!handle.equals(expectedHandle)
                || !Instant.now().isBefore(expiresAt)
                || !result.isUserVerified()) {

            throw new BadCredentialsException(
                "ADDITION_VERIFICATION_FAILED"
            );
        }

        int inserted = jdbc.update(
            """
            INSERT INTO public.passkey_credentials (
                credential_id,
                user_id,
                public_key_cose,
                signature_count,
                nickname
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            result.getKeyId().getId().getBytes(),
            principal.userId(),
            result.getPublicKeyCose().getBytes(),
            result.getSignatureCount(),
            nickname
        );

        if (inserted != 1) {
            throw new IllegalStateException(
                "Credential insertion failed"
            );
        }
    }
}