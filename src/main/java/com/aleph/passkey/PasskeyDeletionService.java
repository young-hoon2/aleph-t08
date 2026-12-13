package com.aleph.passkey;

import java.time.Instant;
import java.util.Arrays;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PasskeyDeletionService {

    private final JdbcTemplate jdbc;

    public PasskeyDeletionService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public static class Rejected extends RuntimeException {

        private final int status;

        public Rejected(int status, String code) {
            super(code);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    private void lockAccount(PasskeyPrincipal principal) {

        var accounts = jdbc.query(
            """
            SELECT id
            FROM public.users
            WHERE id = ?
              AND username = ?
              AND auth_version = ?
            FOR UPDATE
            """,
            (rs, rowNum) -> rs.getLong("id"),
            principal.userId(),
            principal.username(),
            principal.authVersion()
        );

        if (accounts.size() != 1) {
            throw new Rejected(
                401, "SESSION_INVALIDATED"
            );
        }
    }

    private boolean owns(
            PasskeyPrincipal principal,
            byte[] credentialId) {

        Long count = jdbc.queryForObject(
            """
            SELECT COUNT(*)
            FROM public.passkey_credentials
            WHERE user_id = ?
              AND credential_id = ?
            """,
            Long.class,
            principal.userId(),
            credentialId
        );

        return count != null && count == 1L;
    }

    private void checkTarget(
            PasskeyPrincipal principal,
            byte[] target) {

        if (!owns(principal, target)) {
            throw new Rejected(
                404, "CREDENTIAL_NOT_FOUND"
            );
        }

        Long count = jdbc.queryForObject(
            """
            SELECT COUNT(*)
            FROM public.passkey_credentials
            WHERE user_id = ?
            """,
            Long.class,
            principal.userId()
        );

        if (count == null || count <= 1L) {
            throw new Rejected(
                409, "LAST_PASSKEY_REQUIRED"
            );
        }
    }

    @Transactional
    public void validateTarget(
            PasskeyPrincipal principal,
            byte[] target) {

        lockAccount(principal);
        checkTarget(principal, target);
    }

    @Transactional
    public void delete(
            PasskeyPrincipal principal,
            byte[] target,
            byte[] survivor,
            Instant expiresAt) {

        lockAccount(principal);

        if (!Instant.now().isBefore(expiresAt)) {
            throw new Rejected(
                409, "CHALLENGE_UNAVAILABLE"
            );
        }

        checkTarget(principal, target);

        if (Arrays.equals(target, survivor)
                || !owns(principal, survivor)) {

            throw new Rejected(
                409, "SURVIVING_PASSKEY_REQUIRED"
            );
        }

        int deleted = jdbc.update(
            """
            DELETE FROM public.passkey_credentials
            WHERE user_id = ?
              AND credential_id = ?
            """,
            principal.userId(),
            target
        );

        if (deleted != 1) {
            throw new Rejected(
                404, "CREDENTIAL_NOT_FOUND"
            );
        }

        int updated = jdbc.update(
            """
            UPDATE public.users
            SET auth_version = auth_version + 1
            WHERE id = ?
              AND username = ?
              AND auth_version = ?
            """,
            principal.userId(),
            principal.username(),
            principal.authVersion()
        );

        if (updated != 1) {
            throw new Rejected(
                401, "SESSION_INVALIDATED"
            );
        }
    }
}