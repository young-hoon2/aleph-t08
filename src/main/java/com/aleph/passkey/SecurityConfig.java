package com.aleph.passkey;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityContextRepository securityContextRepository() {

        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            JdbcTemplate jdbc,
            SecurityContextRepository contexts)
            throws Exception {

        http
            .securityContext(context -> context
                .requireExplicitSave(true)
                .securityContextRepository(contexts)
            )

            .authorizeHttpRequests(auth -> auth
                .requestMatchers(
                    HttpMethod.GET,
                    "/",
                    "/index.html",
                    "/portfolio-v2.5.html",
                    "/workspace.html",
                    "/workspace.css",
                    "/workspace.js",
                    "/favicon.ico"
                ).permitAll()

                .requestMatchers(
                    HttpMethod.GET,
                    "/api/private/**",
                    "/api/auth/me",
                    "/api/auth/passkeys"
                ).authenticated()

                .requestMatchers(
                    HttpMethod.GET,
                    "/api/auth/csrf"
                ).permitAll()

                .requestMatchers(
                    HttpMethod.POST,
                    "/api/auth/register/start",
                    "/api/auth/register/finish",
                    "/api/auth/register/cancel",
                    "/api/auth/login/start",
                    "/api/auth/login/finish",
                    "/api/auth/login/cancel"
                ).permitAll()

                .requestMatchers(
                    HttpMethod.POST,
                    "/api/auth/passkeys/add/reauth/start",
                    "/api/auth/passkeys/add/reauth/finish",
                    "/api/auth/passkeys/add/finish",
                    "/api/auth/passkeys/add/cancel"
                ).authenticated()

                .requestMatchers(
                    HttpMethod.POST,
                    "/api/auth/passkeys/delete/start",
                    "/api/auth/passkeys/delete/finish",
                    "/api/auth/passkeys/delete/cancel"
                ).authenticated()

                .anyRequest().denyAll()
            )

            .formLogin(AbstractHttpConfigurer::disable)
            .httpBasic(AbstractHttpConfigurer::disable)
            .rememberMe(AbstractHttpConfigurer::disable)
            .requestCache(AbstractHttpConfigurer::disable)

            .csrf(Customizer.withDefaults())

            .logout(logout -> logout
                .logoutUrl("/api/auth/logout")
                .invalidateHttpSession(true)
                .clearAuthentication(true)
                .deleteCookies("ALEPH_T08_SESSION")
                .logoutSuccessHandler(
                    (request, response, authentication) -> {

                        response.setStatus(200);
                        response.setContentType(
                            "application/json;charset=UTF-8"
                        );
                        response.setHeader(
                            "Cache-Control", "no-store"
                        );
                        response.getWriter().write(
                            "{\"status\":\"LOGGED_OUT\"}"
                        );
                    }
                )
            )

            .addFilterBefore(
                new AuthVersionFilter(jdbc),
                AuthorizationFilter.class
            )

            .exceptionHandling(errors -> errors
                .authenticationEntryPoint(
                    (request, response, exception) -> {
                        response.setStatus(401);
                        response.setContentType(
                            "application/json;charset=UTF-8"
                        );
                        response.getWriter().write(
                            "{\"error\":\"AUTHENTICATION_REQUIRED\"}"
                        );
                    }
                )
                .accessDeniedHandler(
                    (request, response, exception) -> {
                        response.setStatus(403);
                        response.setContentType(
                            "application/json;charset=UTF-8"
                        );
                        response.getWriter().write(
                            "{\"error\":\"ACCESS_DENIED\"}"
                        );
                    }
                )
            );

        return http.build();
    }
}