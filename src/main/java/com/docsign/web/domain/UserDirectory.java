package com.docsign.web.domain;

import java.util.List;
import java.util.Optional;

/** Port: where user accounts are stored (JPA in the application, memory in tests). */
public interface UserDirectory {
    Optional<UserAccount> findByUsername(String username);
    UserAccount save(UserAccount user);
    List<UserAccount> findAll();
    long countActiveAdmins();
    long count();
}
