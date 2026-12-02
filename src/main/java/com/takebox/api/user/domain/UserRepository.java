package com.takebox.api.user.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserRepository extends JpaRepository<User, String> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    long countByCreatedAtAfter(Instant after);

    long countByStatus(UserStatus status);

    long countByAdminTrue();

    /**
     * Pesquisa do admin. q: parte do email ou do nome (já com %, em minúsculas).
     * role: producer, artist, listener (sem papéis) ou admin. status: active ou suspended.
     */
    @Query(value = """
            select * from users u
            where (:q is null or lower(u.email) like :q or lower(u.name) like :q)
              and (:status is null or u.status = :status)
              and (:role is null
                   or (:role = 'listener' and u.roles = '')
                   or (:role = 'admin' and u.admin = true)
                   or find_in_set(:role, u.roles) > 0)
            """,
            countQuery = """
            select count(*) from users u
            where (:q is null or lower(u.email) like :q or lower(u.name) like :q)
              and (:status is null or u.status = :status)
              and (:role is null
                   or (:role = 'listener' and u.roles = '')
                   or (:role = 'admin' and u.admin = true)
                   or find_in_set(:role, u.roles) > 0)
            """,
            nativeQuery = true)
    Page<User> search(@Param("q") String q, @Param("status") String status, @Param("role") String role, Pageable pageable);

    @Query(value = "select count(*) from users where find_in_set(:role, roles) > 0", nativeQuery = true)
    long countWithRole(@Param("role") String role);

    @Query(value = "select count(*) from users where roles = ''", nativeQuery = true)
    long countListeners();

    /** Contas novas por dia desde uma data: [dia 'AAAA-MM-DD', total]. */
    @Query(value = "select date_format(created_at, '%Y-%m-%d') as d, count(*) as c from users where created_at >= :from group by d order by d", nativeQuery = true)
    List<Object[]> signupsPerDay(@Param("from") Instant from);
}
