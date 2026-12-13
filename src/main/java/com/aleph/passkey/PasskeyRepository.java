package com.aleph.passkey;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;

import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class PasskeyRepository
        implements CredentialRepository {

    private final JdbcTemplate jdbc;

    public PasskeyRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<RegisteredCredential>
        CREDENTIAL_MAPPER = (rs, rowNum) ->
            RegisteredCredential.builder()
                .credentialId(
                    new ByteArray(
                        rs.getBytes("credential_id")))
                .userHandle(
                    new ByteArray(
                        rs.getBytes("user_handle")))
                .publicKeyCose(
                    new ByteArray(
                        rs.getBytes("public_key_cose")))
                .signatureCount(
                    rs.getLong("signature_count"))
                .build();

    @Override
    public Set<PublicKeyCredentialDescriptor>
            getCredentialIdsForUsername(String username) {

        return new HashSet<>(jdbc.query(
            """
            SELECT c.credential_id
            FROM public.passkey_credentials c
            JOIN public.users u ON u.id = c.user_id
            WHERE u.username = ?
            """,
            (rs, rowNum) ->
                PublicKeyCredentialDescriptor.builder()
                    .id(new ByteArray(
                        rs.getBytes("credential_id")))
                    .build(),
            username
        ));
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(
            String username) {

        return jdbc.query(
            """
            SELECT user_handle
            FROM public.users
            WHERE username = ?
            """,
            (rs, rowNum) ->
                new ByteArray(rs.getBytes("user_handle")),
            username
        ).stream().findFirst();
    }

    @Override
    public Optional<String> getUsernameForUserHandle(
            ByteArray userHandle) {

        return jdbc.query(
            """
            SELECT username
            FROM public.users
            WHERE user_handle = ?
            """,
            (rs, rowNum) -> rs.getString("username"),
            userHandle.getBytes()
        ).stream().findFirst();
    }

    @Override
    public Optional<RegisteredCredential> lookup(
            ByteArray credentialId,
            ByteArray userHandle) {

        return jdbc.query(
            """
            SELECT c.credential_id,
                   c.public_key_cose,
                   c.signature_count,
                   u.user_handle
            FROM public.passkey_credentials c
            JOIN public.users u ON u.id = c.user_id
            WHERE c.credential_id = ?
              AND u.user_handle = ?
            """,
            CREDENTIAL_MAPPER,
            credentialId.getBytes(),
            userHandle.getBytes()
        ).stream().findFirst();
    }

    @Override
    public Set<RegisteredCredential> lookupAll(
            ByteArray credentialId) {

        return new HashSet<>(jdbc.query(
            """
            SELECT c.credential_id,
                   c.public_key_cose,
                   c.signature_count,
                   u.user_handle
            FROM public.passkey_credentials c
            JOIN public.users u ON u.id = c.user_id
            WHERE c.credential_id = ?
            """,
            CREDENTIAL_MAPPER,
            credentialId.getBytes()
        ));
    }
}