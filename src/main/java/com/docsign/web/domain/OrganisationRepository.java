
package com.docsign.web.domain;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OrganisationRepository extends JpaRepository<Organisation, Long> {

    Optional<Organisation> findByOrgCode(String orgCode);

    boolean existsByOrgCode(String orgCode);

    List<Organisation> findAllByOrderByOrgNameAsc();
}