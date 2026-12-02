package com.takebox.api.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** Uma linha do registo de ações. Só se cria; nunca se altera. */
@Entity
@Table(name = "audit_log")
public class AuditEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant at;

    @Column(name = "actor_id", length = 36)
    private String actorId;

    @Column(name = "actor_email", length = 254)
    private String actorEmail;

    @Column(nullable = false, length = 64)
    private String action;

    @Column(name = "target_type", length = 32)
    private String targetType;

    @Column(name = "target_id", length = 64)
    private String targetId;

    @Column(length = 64)
    private String ip;

    @Column(length = 1000)
    private String details;

    protected AuditEntry() {}

    public AuditEntry(Instant at, String actorId, String actorEmail, String action, String targetType, String targetId, String ip, String details) {
        this.at = at;
        this.actorId = actorId;
        this.actorEmail = actorEmail;
        this.action = action;
        this.targetType = targetType;
        this.targetId = targetId;
        this.ip = ip;
        this.details = details == null || details.length() <= 1000 ? details : details.substring(0, 1000);
    }

    public Long getId() { return id; }
    public Instant getAt() { return at; }
    public String getActorId() { return actorId; }
    public String getActorEmail() { return actorEmail; }
    public String getAction() { return action; }
    public String getTargetType() { return targetType; }
    public String getTargetId() { return targetId; }
    public String getIp() { return ip; }
    public String getDetails() { return details; }
}
