package com.aleph.passkey;

import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;

import java.io.IOException;
import java.time.Instant;
import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PasskeyLoginService {

    private final RelyingParty rp;
    private final PasskeyRepository repository;
    private final JdbcTemplate jdbc;

    public PasskeyLoginService(
            RelyingParty rp,
            PasskeyRepository repository,
            JdbcTemplate jdbc) {

        this.rp = rp;
        this.repository = repository;
        this.jdbc = jdbc;
    }

    private record Account(
        long id,
        String username,
        ByteArray userHandle,
        long authVersion
    ) {}

    public record VerifiedLogin(
        long userId,
        String username,
        long authVersion
    ) {}

    private static BadCredentialsException denied() {
        return new BadCredentialsException(
            "LOGIN_VERIFICATION_FAILED"
        );
    }

    public AssertionRequest start(String username) {

        if (username == null
                || !username.matches(
                    "^[a-z0-9][a-z0-9_-]{2,49}$")) {

            throw denied();
        }

        if (repository
                .getCredentialIdsForUsername(username)
                .isEmpty()) {

            throw denied();
        }

        var assertion = rp.startAssertion(
            StartAssertionOptions.builder()
                .username(username)
                .userVerification(
                    UserVerificationRequirement.REQUIRED)
                .timeout(120000L)
                .build()
        );

        if (assertion
                .getPublicKeyCredentialRequestOptions()
                .getAllowCredentials()
                .orElse(List.of())
                .isEmpty()) {

            throw denied();
        }

        return assertion;
    }

    @Transactional
    public VerifiedLogin verify(
            LoginChallengeStore.Pending pending,
            String credentialJson) {

        if (pending == null
                || credentialJson == null
                || credentialJson.isBlank()
                || credentialJson.length() > 131072) {

            throw denied();
        }

        if (!Instant.now().isBefore(
                pending.expiresAt())) {

            throw denied();
        }

        if (!pending.username().equals(
                pending.assertionRequest()
                    .getUsername().orElse(""))) {

            throw denied();
        }

        try {
            var credential =
                PublicKeyCredential
                    .parseAssertionResponseJson(
                        credentialJson
                    );

            // Serialize credential changes per account.
            Account account = jdbc.query(
                """
                SELECT id,
                       username,
                       user_handle,
                       auth_version
                FROM public.users
                WHERE username = ?
                FOR UPDATE
                """,
                (rs, rowNum) -> new Account(
                    rs.getLong("id"),
                    rs.getString("username"),
                    new ByteArray(
                        rs.getBytes("user_handle")),
                    rs.getLong("auth_version")
                ),
                pending.username()
            ).stream()
                .findFirst()
                .orElseThrow(
                    PasskeyLoginService::denied
                );

            if (!Instant.now().isBefore(
                    pending.expiresAt())) {

                throw denied();
            }

            var result = rp.finishAssertion(
                FinishAssertionOptions.builder()
                    .request(pending.assertionRequest())
                    .response(credential)
                    .build()
            );

            if (!result.isSuccess()
                    || !result.isUserVerified()
                    || !result.isSignatureCounterValid()) {

                throw denied();
            }

            var registered = result.getCredential();

            if (!account.username().equals(
                    result.getUsername())
                    || !account.userHandle().equals(
                        registered.getUserHandle())
                    || !credential.getId().equals(
                        registered.getCredentialId())) {

                throw denied();
            }

            long oldCount =
                registered.getSignatureCount();

            long newCount =
                result.getSignatureCount();

            // Zero counters are allowed when both values
            // are zero. Otherwise the counter must increase.
            if (!(oldCount == 0 && newCount == 0)
                    && newCount <= oldCount) {

                throw denied();
            }

            if (newCount < 0
                    || newCount > 4294967295L) {

                throw denied();
            }

            int updated = jdbc.update(
                """
                UPDATE public.passkey_credentials
                SET signature_count = ?,
                    last_used_at = NOW()
                WHERE credential_id = ?
                  AND user_id = ?
                  AND signature_count = ?
                  AND public_key_cose = ?
                """,
                newCount,
                registered.getCredentialId().getBytes(),
                account.id(),
                oldCount,
                registered.getPublicKeyCose().getBytes()
            );

            if (updated != 1) {
                throw denied();
            }

            return new VerifiedLogin(
                account.id(),
                account.username(),
                account.authVersion()
            );

        } catch (IOException
                | AssertionFailedException
                | IllegalArgumentException ex) {

            throw denied();
        }
    }
}