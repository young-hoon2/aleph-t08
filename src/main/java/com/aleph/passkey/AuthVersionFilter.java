package com.aleph.passkey;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;

import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.filter.OncePerRequestFilter;

public class AuthVersionFilter extends OncePerRequestFilter {

    private final JdbcTemplate jdbc;

    public AuthVersionFilter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain)
            throws ServletException, IOException {

        var authentication =
            SecurityContextHolder.getContext()
                .getAuthentication();

        if (authentication == null
                || authentication instanceof
                    AnonymousAuthenticationToken
                || !authentication.isAuthenticated()) {

            chain.doFilter(request, response);
            return;
        }

        boolean valid = false;

        try {
            if (authentication.getPrincipal()
                    instanceof PasskeyPrincipal principal) {

                Long matches = jdbc.queryForObject(
                    """
                    SELECT COUNT(*)
                    FROM public.users
                    WHERE id = ?
                      AND username = ?
                      AND auth_version = ?
                    """,
                    Long.class,
                    principal.userId(),
                    principal.username(),
                    principal.authVersion()
                );

                valid = matches != null && matches == 1L;
            }
        } catch (DataAccessException ex) {

            response.setStatus(503);
            response.setContentType(
                "application/json;charset=UTF-8"
            );
            response.setHeader("Cache-Control", "no-store");
            response.getWriter().write(
                "{\"error\":\"SERVICE_UNAVAILABLE\"}"
            );
            return;
        }

        if (!valid) {

            new SecurityContextLogoutHandler()
                .logout(request, response, authentication);

            response.setStatus(401);
            response.setContentType(
                "application/json;charset=UTF-8"
            );
            response.setHeader("Cache-Control", "no-store");
            response.getWriter().write(
                "{\"error\":\"SESSION_INVALIDATED\"}"
            );
            return;
        }

        chain.doFilter(request, response);
    }
}