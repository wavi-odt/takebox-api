package com.takebox.api.audit;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuditRepository extends JpaRepository<AuditEntry, Long> {

    @Query("""
            select a from AuditEntry a
            where (:action is null or a.action like :action)
              and (:target is null or a.targetId = :target or a.actorId = :target)
            """)
    Page<AuditEntry> search(@Param("action") String action, @Param("target") String target, Pageable pageable);
}
