package com.docsign.web.config;

import java.io.Serializable;

/** Extra data captured from the login form: client address and authenticator code (never kept after login). */
public record LoginDetails(String remoteAddress, String code) implements Serializable {
    private static final long serialVersionUID = 1L;
}
