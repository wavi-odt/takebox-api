package com.takebox.api.settings;

import com.takebox.api.common.error.ApiException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Lê e grava as definições. Guarda-as em memória 5 segundos para não ir à base de dados em cada pedido. */
@Service
public class SettingsService {

    private static final Duration CACHE = Duration.ofSeconds(5);

    private final AppSettingRepository repo;
    private final Clock clock;
    private volatile AppSettings cached;
    private volatile Instant cachedAt = Instant.EPOCH;

    public SettingsService(AppSettingRepository repo, Clock clock) {
        this.repo = repo;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public AppSettings get() {
        Instant now = clock.instant();
        AppSettings c = cached;
        if (c != null && now.isBefore(cachedAt.plus(CACHE))) return c;
        Map<String, String> m = repo.findAll().stream().collect(Collectors.toMap(AppSetting::getName, AppSetting::getValue));
        AppSettings s = new AppSettings(
                m.getOrDefault("announcement", AppSettings.DEFAULTS.announcement()),
                Boolean.parseBoolean(m.getOrDefault("signupsOpen", String.valueOf(AppSettings.DEFAULTS.signupsOpen()))),
                Boolean.parseBoolean(m.getOrDefault("maintenance", String.valueOf(AppSettings.DEFAULTS.maintenance()))));
        cached = s;
        cachedAt = now;
        return s;
    }

    @Transactional
    public AppSettings save(AppSettings s) {
        String announcement = s.announcement() == null ? "" : s.announcement().replaceAll("\\p{Cntrl}", " ").strip();
        if (announcement.length() > 300) throw ApiException.badRequest("invalid_request");
        Instant now = clock.instant();
        put("announcement", announcement, now);
        put("signupsOpen", String.valueOf(s.signupsOpen()), now);
        put("maintenance", String.valueOf(s.maintenance()), now);
        cached = null;
        return get();
    }

    /** Esquece a cópia em memória (testes, ou depois de mudar a base de dados à mão). */
    public void evict() {
        cached = null;
    }

    private void put(String name, String value, Instant now) {
        repo.findById(name).ifPresentOrElse(x -> x.setValue(value, now), () -> repo.save(new AppSetting(name, value, now)));
    }
}
