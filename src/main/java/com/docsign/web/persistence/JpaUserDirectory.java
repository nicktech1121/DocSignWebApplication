package com.docsign.web.persistence;

import com.docsign.web.domain.Role;
import com.docsign.web.domain.UserAccount;
import com.docsign.web.domain.UserDirectory;
import java.util.List;
import java.util.Optional;
import org.springframework.stereotype.Component;

/** Adapter: stores the domain's user accounts with Spring Data JPA. */
@Component
public class JpaUserDirectory implements UserDirectory {

    private final UserRepository repo;

    public JpaUserDirectory(UserRepository repo) {
        this.repo = repo;
    }

    @Override
    public Optional<UserAccount> findByUsername(String username) {
        return repo.findByUsername(username).map(UserEntity::toDomain);
    }

    @Override
    public UserAccount save(UserAccount u) {
        UserEntity e = u.getId() == null ? UserEntity.empty() : repo.findById(u.getId()).orElseGet(UserEntity::empty);
        e.copyFrom(u);
        e = repo.save(e);
        u.setId(e.getId());
        return u;
    }

    @Override
    public List<UserAccount> findAll() {
        return repo.findAll().stream().map(UserEntity::toDomain).toList();
    }

    @Override
    public long countActiveAdmins() {
        return repo.countByRoleAndEnabledTrue(Role.ADMIN);
    }

    @Override
    public long count() {
        return repo.count();
    }
}
