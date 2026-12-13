package com.aleph.passkey;

import java.io.Serializable;
import java.security.Principal;

public record PasskeyPrincipal(
    long userId,
    String username,
    long authVersion
) implements Principal, Serializable {

    @Override
    public String getName() {
        return username;
    }
}