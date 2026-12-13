package com.aleph.passkey;

import java.util.List;

import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/private/items")
public class PrivateItemsController {

    private final JdbcTemplate jdbc;

    public PrivateItemsController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record PrivateItem(
        long id,
        String category,
        String title,
        String content
    ) {}

    private static final RowMapper<PrivateItem> MAPPER =
        (rs, rowNum) -> new PrivateItem(
            rs.getLong("id"),
            rs.getString("category"),
            rs.getString("title"),
            rs.getString("content")
        );

    @GetMapping
    public List<PrivateItem> list(
            Authentication authentication) {

        return jdbc.query(
            """
            SELECT p.id, p.category, p.title, p.content
            FROM public.private_items p
            JOIN public.users u ON u.id = p.user_id
            WHERE u.username = ?
            ORDER BY p.id
            """,
            MAPPER,
            authentication.getName()
        );
    }

    @GetMapping("/{id}")
    public ResponseEntity<PrivateItem> detail(
            @PathVariable("id") long id,
            Authentication authentication) {

        List<PrivateItem> items = jdbc.query(
            """
            SELECT p.id, p.category, p.title, p.content
            FROM public.private_items p
            JOIN public.users u ON u.id = p.user_id
            WHERE p.id = ?
              AND u.username = ?
            """,
            MAPPER,
            id,
            authentication.getName()
        );

        if (items.isEmpty()) {
            return ResponseEntity.notFound().build();
        }

        return ResponseEntity.ok(items.getFirst());
    }
}