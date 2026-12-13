package com.aleph.passkey;

import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class DatabaseGuard implements ApplicationRunner {

    private final JdbcTemplate jdbc;
    private final String expectedDatabase;
    private final String expectedRole;

    public DatabaseGuard(
            JdbcTemplate jdbc,
            @Value("${aleph.expected-database}")
            String expectedDatabase,
            @Value("${aleph.expected-role}")
            String expectedRole) {

        this.jdbc = jdbc;
        this.expectedDatabase = expectedDatabase;
        this.expectedRole = expectedRole;
    }

    @Override
    public void run(ApplicationArguments args) {

        boolean validPair =
            ("neondb".equals(expectedDatabase)
                && "passkey_app".equals(expectedRole))
            ||
            ("passkey_test".equals(expectedDatabase)
                && "passkey_test_app".equals(expectedRole));

        if (!validPair) {
            throw new IllegalStateException(
                "Invalid T08 database-role configuration"
            );
        }

        Map<String, Object> identity = jdbc.queryForMap(
            """
            SELECT current_database() AS db,
                   current_user AS role
            """
        );

        if (!expectedDatabase.equals(identity.get("db"))
                || !expectedRole.equals(identity.get("role"))) {

            throw new IllegalStateException(
                "Unexpected T08 database identity"
            );
        }

        System.out.println(
            "T08 DATABASE GUARD PASS: "
            + expectedDatabase + " / " + expectedRole
        );
    }
}