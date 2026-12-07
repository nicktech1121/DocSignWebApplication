
package com.docsign.web.web;

import com.docsign.web.domain.AuditEntry;
import com.docsign.web.domain.AuditService;
import com.docsign.web.security.TenantContext;
import java.util.List;
import java.util.Objects;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class OrganisationJournalController {

    private final AuditService auditService;
    private final TenantContext tenantContext;

    public OrganisationJournalController(AuditService auditService, TenantContext tenantContext) {
        this.auditService = Objects.requireNonNull(auditService, "auditService");
        this.tenantContext = Objects.requireNonNull(tenantContext, "tenantContext");
    }

    @GetMapping("/org/journal")
    @PreAuthorize("hasAnyRole('ORG_ADMIN', 'OPERATOR')")
    public String journal(@RequestParam(name = "ref", required = false) String ref, Model model) {
        String orgCode = tenantContext.currentOrgCode();
        List<AuditEntry> entries = (ref != null && !ref.isBlank())
            ? auditService.findByOrganisationAndRef(orgCode, ref)
            : auditService.findByOrganisation(orgCode);

        model.addAttribute("orgCode", orgCode);
        model.addAttribute("refFilter", ref != null ? ref.trim().toUpperCase() : "");
        model.addAttribute("entries", entries);
        return "org-journal";
    }
}