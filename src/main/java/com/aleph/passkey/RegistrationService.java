package com.aleph.passkey;

import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.data.ByteArray;

import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RegistrationService {

    private final JdbcTemplate jdbc;

    public RegistrationService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional
    public long createAccount(
            String username,
            String nickname,
            ByteArray userHandle,
            RegistrationResult result) {

        Long userId = jdbc.queryForObject(
            """
            INSERT INTO public.users (
                username, user_handle
            )
            VALUES (?, ?)
            RETURNING id
            """,
            Long.class,
            username,
            userHandle.getBytes()
        );

        if (userId == null) {
            throw new IllegalStateException(
                "Account creation failed"
            );
        }

        jdbc.update(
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
            userId,
            result.getPublicKeyCose().getBytes(),
            result.getSignatureCount(),
            nickname
        );

        // Synthetic content only.
        // Different accounts receive different data.

        String marker = UUID.randomUUID().toString();

        insertItem(
            userId,
            "PROJECT_MEMO",
            "Synthetic project memo",
            "Fictional project record: " + marker
        );

        insertItem(
            userId,
            "LEARNING_PLAN",
            "Synthetic learning plan",
            "Fictional learning record: " + marker
        );

        insertItem(
            userId,
            "REFLECTION",
            "Synthetic reflection",
            "Fictional reflection record: " + marker
        );

        return userId;
    }

    private void insertItem(
            long userId,
            String category,
            String title,
            String content) {

        jdbc.update(
            """
            INSERT INTO public.private_items (
                user_id, category, title, content
            )
            VALUES (?, ?, ?, ?)
            """,
            userId, category, title, content
        );
    }
}