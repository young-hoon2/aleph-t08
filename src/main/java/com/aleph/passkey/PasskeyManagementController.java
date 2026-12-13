package com.aleph.passkey;

import java.time.Instant;
import java.util.Base64;
import java.util.List;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth/passkeys")
public class PasskeyManagementController {

    private final JdbcTemplate jdbc;

    public PasskeyManagementController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record PasskeySummary(
        String credentialId,
        String nickname,
        Instant createdAt,
        Instant lastUsedAt
    ) {}

    @GetMapping
    public ResponseEntity<List<PasskeySummary>> list(
            @AuthenticationPrincipal PasskeyPrincipal principal) {

        if (principal == null) {
            return ResponseEntity.status(401)
                .cacheControl(CacheControl.noStore())
                .build();
        }

        List<PasskeySummary> credentials = jdbc.query(
            """
            SELECT
                c.credential_id,
                c.nickname,
                c.created_at,
                c.last_used_at
            FROM public.passkey_credentials c
            JOIN public.users u
              ON u.id = c.user_id
            WHERE u.id = ?
              AND u.username = ?
              AND u.auth_version = ?
            ORDER BY c.created_at, c.credential_id
            """,
            (rs, rowNum) -> {

                var lastUsed = rs.getTimestamp("last_used_at");

                return new PasskeySummary(
                    Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString(
                            rs.getBytes("credential_id")
                        ),
                    rs.getString("nickname"),
                    rs.getTimestamp("created_at").toInstant(),
                    lastUsed == null
                        ? null
                        : lastUsed.toInstant()
                );
            },
            principal.userId(),
            principal.username(),
            principal.authVersion()
        );

        return ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .body(credentials);
    }
}