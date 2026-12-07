package com.docsign.web.persistence;

import com.docsign.web.domain.Role;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<UserEntity, Long> {
    Optional<UserEntity> findByUsername(String username);
    long countByRoleAndEnabledTrue(Role role);
}
