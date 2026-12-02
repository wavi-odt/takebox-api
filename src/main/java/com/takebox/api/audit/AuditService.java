package com.takebox.api.audit;

import java.time.Clock;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Escreve no registo de ações. Os detalhes nunca levam palavras-passe, tokens nem códigos. */
@Service
public class AuditService {

    /** Quem fez a ação (null quando é o sistema). */
    public record Actor(String id, String email, String ip) {
        public static final Actor SYSTEM = new Actor(null, null, null);
    }

    private final AuditRepository repo;
    private final Clock clock;

    public AuditService(AuditRepository repo, Clock clock) {
        this.repo = repo;
        this.clock = clock;
    }

    /** Grava na mesma transação da ação: se a ação falhar, a linha também não fica. */
    @Transactional
    public void record(Actor actor, String action, String targetType, String targetId, String details) {
        repo.save(new AuditEntry(clock.instant(), actor.id(), actor.email(), action, targetType, targetId, actor.ip(), details));
    }
}
